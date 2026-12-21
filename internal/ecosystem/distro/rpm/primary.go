// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package rpm

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

var (
	errPrimary     = errors.New("the package list is not an RPM package list")
	errTooMany     = ecosystem.Errorf(ecosystem.CodeSizeLimit, "the package list names more than %d packages", maxPackages)
	errOpenSum     = errors.New("the unpacked package list does not match the checksum in repomd.xml")
	errPackageType = errors.New("the package list names a package entry of an unknown type")
)

// pkgFile is a package of a package list: its name and version for the policy, and its checksum. An entry whose
// name, version, or location the adapter refuses has an empty name: the location is listed, and nothing is served
// from it.
type pkgFile struct {
	name, version string
	alg, sum      string // empty when the list states no checksum the core checks
}

// index is a package list by the location of each package, relative to the repository.
type index struct {
	files map[string]pkgFile
}

// primaryPackage is the part of a package element that the adapter reads (createrepo_c(8); the schema is
// rpm-metadata's primary.xml, https://github.com/rpm-software-management/createrepo_c/tree/master/doc).
type primaryPackage struct {
	Type    string `xml:"type,attr"`
	Name    string `xml:"name"`
	Version struct {
		Epoch string `xml:"epoch,attr"`
		Ver   string `xml:"ver,attr"`
		Rel   string `xml:"rel,attr"`
	} `xml:"version"`
	Checksum checksum `xml:"checksum"`
	Location location `xml:"location"`
}

// parsePrimary reads an unpacked package list from r and checks it against sum, the open-checksum of repomd.xml,
// of the algorithm alg, HashSHA256 or HashSHA512. The index holds every location the list names. A package whose
// name the normalizer refuses, whose version the version rule refuses, or whose location has xml:base is in it
// without a name; a location that two packages name is in it without a checksum. The core blocks both.
func (a *Adapter) parsePrimary(r io.Reader, alg, sum string) (*index, error) {
	h := sha256.New()
	if alg == HashSHA512 {
		h = sha512.New()
	}
	// decodePrimary reads to the end of r, so h sees every byte.
	idx, err := a.decodePrimary(&runGuard{r: io.TeeReader(r, h)})
	if err != nil {
		return nil, err
	}
	if hex.EncodeToString(h.Sum(nil)) != sum {
		return nil, errOpenSum
	}
	return idx, nil
}

// decodePrimary reads the package elements of a package list.
func (a *Adapter) decodePrimary(r io.Reader) (*index, error) {
	d := xml.NewTokenDecoder(&tokenLimiter{d: xml.NewDecoder(r)})
	idx := &index{files: map[string]pkgFile{}}
	seen := 0
	for {
		tok, err := d.Token()
		if err == io.EOF {
			if seen == 0 {
				return nil, errPrimary
			}
			return idx, nil
		}
		if err != nil {
			return nil, primaryError(err)
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if seen == 0 && start.Name.Local != "metadata" {
			return nil, errPrimary
		}
		seen++
		if start.Name.Local != "package" {
			continue
		}
		if err := a.addPackage(d, start, idx); err != nil {
			return nil, err
		}
	}
}

// primaryError keeps a limit error of the guards and wraps any other error of the decoder.
func primaryError(err error) error {
	for _, limit := range []error{errRun, errMarkup, errDepth, errPackageText, errLocations} {
		if errors.Is(err, limit) {
			return limit
		}
	}
	return fmt.Errorf("%w: %w", errPrimary, err)
}

// addPackage decodes one package element and adds it to idx.
func (a *Adapter) addPackage(d *xml.Decoder, start xml.StartElement, idx *index) error {
	var p primaryPackage
	if err := d.DecodeElement(&p, &start); err != nil {
		return primaryError(err)
	}
	if p.Type != "rpm" {
		return errPackageType
	}
	href := p.Location.Href
	if href == "" {
		return nil
	}
	if prev, dup := idx.files[href]; dup {
		idx.files[href] = pkgFile{name: prev.name, version: prev.version}
		return nil
	}
	if len(idx.files) >= a.maxPackages {
		return errTooMany
	}
	f, ok := a.packageOf(p)
	if !ok || p.Location.based() {
		f = pkgFile{}
	}
	idx.files[href] = f
	return nil
}

// packageOf returns the name, the version key, and the checksum of a package element, and false when the name or
// the version is not one the rules take.
func (a *Adapter) packageOf(p primaryPackage) (pkgFile, bool) {
	name, err := a.normalize(p.Name)
	if err != nil {
		return pkgFile{}, false
	}
	epoch := p.Version.Epoch
	if epoch == "" {
		epoch = "0"
	}
	v, err := a.versionKey(epoch + ":" + p.Version.Ver + "-" + p.Version.Rel)
	if err != nil {
		return pkgFile{}, false
	}
	f := pkgFile{name: name, version: v}
	f.alg, f.sum, _ = p.Checksum.hash()
	return f, true
}

// lookup returns the package of a location of the index.
func (idx *index) lookup(href string) (pkgFile, bool) {
	f, ok := idx.files[href]
	return f, ok
}

// The memory of an index besides the bytes of its strings: the map header, and per entry the string headers of the
// key and of pkgFile (5 x 16 bytes), the free slots of the map, and the rounding of each string to an allocation
// size. Measured with runtime.MemStats on Go 1.27.5 for lists of 1,000 to 300,000 packages (2026-12-21): 134 to 211
// bytes per entry besides the string bytes; entryCost takes the highest, rounded up.
const (
	indexCost = 64
	entryCost = 224
)

// weight is the cost of the index in the cache: the bytes of its strings and of the map that holds them.
func (idx *index) weight() int64 {
	w := int64(indexCost)
	for href, f := range idx.files {
		w += int64(entryCost + len(href) + len(f.name) + len(f.version) + len(f.alg) + len(f.sum))
	}
	return w
}

// locationIn returns the location of the file at path relative to the repository folder root, and false when the
// path is not below it.
func locationIn(root, path string) (string, bool) {
	rel, ok := strings.CutPrefix(path, root)
	return rel, ok && rel != ""
}
