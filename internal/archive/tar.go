// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package archive

import (
	"archive/tar"
	"context"
	"errors"
	"io"
	"math"
	"strings"
)

// tarEndSize is the end-of-archive marker: two 512-byte blocks of zero bytes
// (POSIX pax, ustar format, https://pubs.opengroup.org/onlinepubs/9799919799/utilities/pax.html).
const tarEndSize = 2 * 512

// paxSparsePrefix starts the PAX records of a GNU sparse file.
const paxSparsePrefix = "GNU.sparse."

var (
	errTarNoEnd    = errors.New("tar: the stream ends without the end-of-archive marker")
	errTarAfterEnd = errors.New("tar: data follows the end-of-archive marker")
)

// WalkTar checks every entry of the tar stream r and calls fn for each in archive order. Wrap a gzip stream with
// NewGzipReader first; the limits of both readers hold.
//
// Each header is checked before fn sees its entry: the entry count, the name rules, names that collide under case
// folding or as a file and a folder, and the entry type (regular file or directory only; links, devices, sparse
// files, and PAX global headers are refused). After the last entry, WalkTar requires the end-of-archive marker
// right after the data of that entry and only zero bytes after it, so a stream that was cut at an entry boundary
// is refused.
//
// An error is a *LimitError, a *RuleError, an error that wraps an error of ctx or of r, or the error of fn. fn may
// have been called for earlier entries; after an error, the caller must not use what fn learned.
func WalkTar(ctx context.Context, r io.Reader, lim Limits, fn WalkFunc) error {
	m, err := newMeter(ctx, lim)
	if err != nil {
		return err
	}
	in := &tailReader{r: &inputReader{m: m, r: r}}
	tr := tar.NewReader(in)
	names := newNameSet(lim.MaxEntries)
	for {
		if err := m.check(); err != nil {
			return err
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			return checkTarEnd(m, in)
		}
		// ErrInsecurePath comes only with GODEBUG tarinsecurepath=0, and the header is valid with it.
		if err != nil && !errors.Is(err, tar.ErrInsecurePath) {
			return m.wrap("", err)
		}
		e, err := checkTarHeader(lim, hdr)
		if err != nil {
			return m.fail(err)
		}
		if err := names.add(e.Name, e.Dir); err != nil {
			return m.fail(err)
		}
		in.markEntry(e.Size)
		if err := walkTarEntry(m, tr, e, fn); err != nil {
			return err
		}
	}
}

func checkTarHeader(lim Limits, hdr *tar.Header) (Entry, error) {
	e := Entry{Name: hdr.Name, Dir: hdr.Typeflag == tar.TypeDir, Size: hdr.Size}
	if rule := checkName(hdr.Name, e.Dir); rule != "" {
		return e, &RuleError{Rule: rule, Name: hdr.Name}
	}
	if hdr.Typeflag == tar.TypeGNUSparse || hasSparseRecord(hdr.PAXRecords) {
		return e, &RuleError{Rule: RuleSparse, Name: hdr.Name}
	}
	// archive/tar turns the legacy type of a regular file into TypeReg. A PAX global header is refused too:
	// archive/tar does not apply it to the entries that follow, and other readers do.
	if hdr.Typeflag != tar.TypeReg && !e.Dir {
		return e, &RuleError{Rule: RuleNonRegular, Name: hdr.Name}
	}
	if e.Dir && hdr.Size != 0 {
		return e, &RuleError{Rule: RuleDirContent, Name: hdr.Name}
	}
	if hdr.Size > lim.MaxEntrySize {
		return e, &LimitError{Limit: LimitEntrySize, Max: lim.MaxEntrySize, Name: hdr.Name}
	}
	return e, nil
}

// hasSparseRecord finds the PAX records of a GNU sparse file. archive/tar expands its holes, so a few bytes of input
// would read as a large file, and other readers may not expand them at all.
func hasSparseRecord(records map[string]string) bool {
	for key := range records {
		if strings.HasPrefix(key, paxSparsePrefix) {
			return true
		}
	}
	return false
}

func walkTarEntry(m *meter, tr *tar.Reader, e Entry, fn WalkFunc) error {
	if e.Dir {
		return fn(e, emptyReader{})
	}
	er := &entryReader{m: m, r: tr, name: e.Name, max: m.lim.MaxEntrySize}
	if err := fn(e, er); err != nil {
		return err
	}
	return er.drain()
}

func checkTarEnd(m *meter, in *tailReader) error {
	if in.pos-in.mark < tarEndSize || in.nonZero {
		return m.wrap("", errTarNoEnd)
	}
	// Writers pad the stream with zero bytes to a full record; anything else after the marker is data that some
	// reader may still read.
	if _, err := io.Copy(io.Discard, in); err != nil {
		return m.wrap("", err)
	}
	if in.nonZero {
		return m.wrap("", errTarAfterEnd)
	}
	return m.err
}

// tailReader finds out whether the stream after the last entry holds only zero bytes. archive/tar reads its input
// exactly to the end of each header, and this input has no buffer, so pos is where the data of the entry starts.
type tailReader struct {
	r       io.Reader
	pos     int64
	mark    int64
	nonZero bool
}

// markEntry records where the data of the entry just read ends, with its padding to a 512-byte block.
func (t *tailReader) markEntry(size int64) {
	padded := size
	if rest := size % 512; rest != 0 {
		padded = satAdd(size, 512-rest)
	}
	t.mark = satAdd(t.pos, padded)
	t.nonZero = false
}

func (t *tailReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	skip := max(0, min(int64(n), t.mark-t.pos))
	for _, c := range p[skip:n] {
		if c != 0 {
			t.nonZero = true
			break
		}
	}
	t.pos += int64(n)
	return n, err
}

// satAdd adds two sizes that are not negative and stops at the largest int64.
func satAdd(a, b int64) int64 {
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}
