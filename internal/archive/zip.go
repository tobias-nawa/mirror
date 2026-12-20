// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package archive

import (
	"archive/zip"
	"context"
	"errors"
	"io"
	"io/fs"
	"strings"
)

// Bits of the general purpose flag of a zip entry (APPNOTE.TXT 4.4.4,
// https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT): 0 encrypted, 6 strong encryption, 13 encrypted
// central directory.
const zipEncryptedFlags = 1<<0 | 1<<6 | 1<<13

var errNegativeSize = errors.New("zip: the input size is negative")

// WalkZip checks every entry of the zip file in r, which has size bytes, and calls fn for each in archive order.
//
// Before fn is first called, WalkZip checks the structure and the header of every entry: the central directory
// fills the space between the entries and the end record, with no data before, between, or after; the entry count;
// the name rules; names that collide under case folding or as a file and a folder; the entry type (regular file or
// directory only); encryption; the method (store or deflate); the declared sizes; and that each local header has the
// name, flags, and method of its central directory record. While fn reads, the limits hold on the bytes that
// decompression returns.
//
// An error is a *LimitError, a *RuleError, an error that wraps an error of ctx or of r, or the error of fn. After an
// error, the caller must not use what fn learned.
func WalkZip(ctx context.Context, r io.ReaderAt, size int64, lim Limits, fn WalkFunc) error {
	m, err := newMeter(ctx, lim)
	if err != nil {
		return err
	}
	if size > lim.MaxInputSize {
		return m.fail(&LimitError{Limit: LimitInputSize, Max: lim.MaxInputSize})
	}
	if size < 0 {
		return m.wrap("", errNegativeSize)
	}
	in := inputReaderAt{m: m, r: r}
	offsets, err := scanZipDirectory(in, size, lim.MaxEntries)
	if err != nil {
		return failOrWrap(m, err)
	}
	zr, err := zip.NewReader(in, size)
	// ErrInsecurePath comes only with GODEBUG zipinsecurepath=0, and the reader is valid with it. The name rules
	// below are stricter and do not depend on the system.
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		return m.wrap("", err)
	}
	if len(zr.File) != len(offsets) {
		return m.wrap("", errZipDirectory)
	}
	if err := checkZipHeaders(m, in, zr.File, offsets); err != nil {
		return err
	}
	for _, f := range zr.File {
		if err := m.check(); err != nil {
			return err
		}
		if err := walkZipEntry(m, f, fn); err != nil {
			return err
		}
	}
	return m.err
}

// checkZipHeaders runs every check that needs no content, so that a zip that breaks a rule is refused before any
// entry is decompressed.
func checkZipHeaders(m *meter, r io.ReaderAt, files []*zip.File, offsets []int64) error {
	names := newNameSet(m.lim.MaxEntries)
	var total int64
	var buf []byte
	for i, f := range files {
		dir, err := checkZipHeader(m.lim, &f.FileHeader)
		if err != nil {
			return m.fail(err)
		}
		if buf, err = checkLocalHeader(r, offsets[i], f, buf); err != nil {
			return failOrWrap(m, err)
		}
		if err := names.add(f.Name, dir); err != nil {
			return m.fail(err)
		}
		// checkZipHeader limited the size to MaxEntrySize, so it fits an int64.
		size := int64(f.UncompressedSize64)
		if size > m.lim.MaxTotalSize-total {
			return m.fail(&LimitError{Limit: LimitTotalSize, Max: m.lim.MaxTotalSize, Name: f.Name})
		}
		total += size
	}
	return nil
}

// checkZipHeader checks one header and reports whether it is a directory.
func checkZipHeader(lim Limits, h *zip.FileHeader) (bool, error) {
	mode := h.Mode()
	// Mode adds fs.ModeDir to a name that ends in a slash; archive/zip opens such an entry as a directory.
	dir := strings.HasSuffix(h.Name, "/")
	if rule := checkName(h.Name, dir); rule != "" {
		return false, &RuleError{Rule: rule, Name: h.Name}
	}
	if mode.Type()&^fs.ModeDir != 0 || mode.IsDir() != dir {
		return false, &RuleError{Rule: RuleNonRegular, Name: h.Name}
	}
	if h.Flags&zipEncryptedFlags != 0 {
		return false, &RuleError{Rule: RuleEncrypted, Name: h.Name}
	}
	if h.Method != zip.Store && h.Method != zip.Deflate {
		return false, &RuleError{Rule: RuleMethod, Name: h.Name}
	}
	if dir && h.UncompressedSize64 != 0 {
		return false, &RuleError{Rule: RuleDirContent, Name: h.Name}
	}
	if h.UncompressedSize64 > uint64(lim.MaxEntrySize) {
		return false, &LimitError{Limit: LimitEntrySize, Max: lim.MaxEntrySize, Name: h.Name}
	}
	return dir, nil
}

func walkZipEntry(m *meter, f *zip.File, fn WalkFunc) error {
	e := Entry{Name: f.Name, Dir: strings.HasSuffix(f.Name, "/"), Size: int64(f.UncompressedSize64)}
	if e.Dir {
		return fn(e, emptyReader{})
	}
	rc, err := f.Open()
	if err != nil {
		return m.wrap(f.Name, err)
	}
	// Close of a zip entry reader releases the decompressor and has no error to report.
	defer func() { _ = rc.Close() }()
	er := &entryReader{m: m, r: rc, name: f.Name, max: m.lim.MaxEntrySize}
	if err := fn(e, er); err != nil {
		return err
	}
	return er.drain()
}

// failOrWrap records an error of this package as it is and wraps any other error as a format error.
func failOrWrap(m *meter, err error) error {
	var le *LimitError
	var re *RuleError
	if errors.As(err, &le) || errors.As(err, &re) {
		return m.fail(err)
	}
	return m.wrap("", err)
}
