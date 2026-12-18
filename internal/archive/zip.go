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

// WalkZip checks every entry of the zip file in r, which has size bytes, and calls fn for each in archive order.
//
// Before fn is first called, WalkZip checks the header of every entry: the entry count, the name rules, duplicate
// names under case folding, the entry type (regular file or directory only), encryption, the method (store or
// deflate), and the declared sizes. While fn reads, the limits hold on the bytes that decompression returns.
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
	zr, err := zip.NewReader(inputReaderAt{m: m, r: r}, size)
	// ErrInsecurePath comes only with GODEBUG zipinsecurepath=0, and the reader is valid with it. The name rules
	// below are stricter and do not depend on the system.
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		return m.wrap("", err)
	}
	if err := checkZipHeaders(m, zr.File); err != nil {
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
func checkZipHeaders(m *meter, files []*zip.File) error {
	if len(files) > m.lim.MaxEntries {
		return m.fail(&LimitError{Limit: LimitEntries, Max: int64(m.lim.MaxEntries)})
	}
	names := nameSet{}
	var total int64
	for _, f := range files {
		dir, err := checkZipHeader(m.lim, &f.FileHeader)
		if err != nil {
			return m.fail(err)
		}
		if !names.add(f.Name, dir) {
			return m.fail(&RuleError{Rule: RuleDuplicate, Name: f.Name})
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
