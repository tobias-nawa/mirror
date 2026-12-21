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

// maxRun bounds the bytes between two "<" of a package list, and so the size of one text or one tag that the XML
// decoder holds in memory. A description of Fedora 44 has at most a few KB (read on 2026-12-21). Starting value.
const maxRun = 1 << 20

var (
	errPrimary = errors.New("the package list is not an RPM package list")
	errTooMany = ecosystem.Errorf(ecosystem.CodeSizeLimit, "the package list names more than %d packages", maxPackages)
	errRun     = ecosystem.Errorf(ecosystem.CodeSizeLimit, "the package list has a text or a tag longer than %d bytes",
		maxRun)
	errOpenSum     = errors.New("the unpacked package list does not match the checksum in repomd.xml")
	errPackageType = errors.New("the package list names a package entry of an unknown type")
)

// pkgFile is a package of a package list: its name and version for the policy, and its checksum.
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
// of the algorithm alg, HashSHA256 or HashSHA512. It returns the index of the packages that the rules accept: a name the normalizer takes, a
// version the version rule takes, and a location without xml:base. A location that two packages name is in the
// index without a checksum, so the core blocks it.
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
	d := xml.NewDecoder(r)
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

func primaryError(err error) error {
	if errors.Is(err, errRun) {
		return errRun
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
	if href == "" || p.Location.based() {
		return nil
	}
	if _, dup := idx.files[href]; dup {
		idx.files[href] = pkgFile{name: idx.files[href].name, version: idx.files[href].version}
		return nil
	}
	if len(idx.files) >= a.maxPackages {
		return errTooMany
	}
	f, ok := a.packageOf(p)
	if ok {
		idx.files[href] = f
	}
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

// runGuard fails a read when more than maxRun bytes follow each other without a "<".
type runGuard struct {
	r   io.Reader
	run int
}

func (g *runGuard) Read(p []byte) (int, error) {
	n, err := g.r.Read(p)
	for _, c := range p[:n] {
		if c == '<' {
			g.run = 0
			continue
		}
		g.run++
		if g.run > maxRun {
			return 0, errRun
		}
	}
	return n, err
}

// lookup returns the package of a location of the index.
func (idx *index) lookup(href string) (pkgFile, bool) {
	f, ok := idx.files[href]
	return f, ok
}

// weight is the cost of the index in the cache: its number of packages, at least 1.
func (idx *index) weight() int64 { return max(int64(len(idx.files)), 1) }

// locationIn returns the location of the file at path relative to the repository folder root, and false when the
// path is not below it.
func locationIn(root, path string) (string, bool) {
	rel, ok := strings.CutPrefix(path, root)
	return rel, ok && rel != ""
}
