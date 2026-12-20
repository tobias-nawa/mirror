// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

// Limits of the central directory of an archive. The npm archive, the largest, had 234,596 entries and a central
// directory of 15,345,897 bytes on 2026-12-19 (its zip64 end record); each limit is four times that or more.
// Variables for tests.
var (
	maxArchiveEntries = 1 << 20
	maxDirectorySize  = 64 << 20
)

// Records of the zip format, APPNOTE.TXT 4.3.12 to 4.3.16
// (https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT): signature and fixed length of each.
const (
	sigHeader       = 0x02014b50
	sigEnd          = 0x06054b50
	sigZip64Locator = 0x07064b50
	sigZip64End     = 0x06064b50
	headerLen       = 46
	endLen          = 22
	zip64LocatorLen = 20
	zip64EndLen     = 56
)

var errDirectory = errors.New("not a zip file in the form the export writes")

// checkDirectory bounds the central directory of the zip archive r before archive/zip reads it, since archive/zip
// keeps one File per entry in memory. It reads the end record, and the zip64 end record when the end record points
// to it, and refuses an archive with a comment, with data before the directory or between the directory and its end
// record, or with more entries or directory bytes than the limits. The export writes neither a comment nor such
// data. Then it walks the directory headers the way archive/zip does, until a header does not start with its
// signature, and refuses more headers or bytes than the limits: archive/zip reads headers until one fails, not the
// number the end record names.
func checkDirectory(r io.ReaderAt, size int64) error {
	if size < endLen {
		return errDirectory
	}
	end := make([]byte, endLen)
	if _, err := r.ReadAt(end, size-endLen); err != nil {
		return fmt.Errorf("read the end record: %w", err)
	}
	le := binary.LittleEndian
	// With no comment, the end record is the last endLen bytes, where archive/zip looks first.
	if le.Uint32(end) != sigEnd || le.Uint16(end[20:]) != 0 {
		return fmt.Errorf("%w: it does not end with an end record without a comment", errDirectory)
	}
	count, dirSize, dirOff := uint64(le.Uint16(end[10:])), uint64(le.Uint32(end[12:])), uint64(le.Uint32(end[16:]))
	endOff := uint64(size - endLen)
	if count == 0xffff || dirSize == 0xffffffff || dirOff == 0xffffffff {
		var err error
		if count, dirSize, dirOff, endOff, err = readZip64End(r, endOff, count, dirSize, dirOff); err != nil {
			return err
		}
	}
	switch {
	case count > uint64(maxArchiveEntries):
		return fmt.Errorf("the archive names %d entries, the limit is %d", count, maxArchiveEntries)
	case dirSize > uint64(maxDirectorySize):
		return fmt.Errorf("the central directory has %d bytes, the limit is %d", dirSize, maxDirectorySize)
	case dirOff > endOff || endOff-dirOff != dirSize || dirOff > math.MaxInt64:
		return fmt.Errorf("%w: the directory does not end where its end record starts", errDirectory)
	}
	return walkDirectory(r, int64(dirOff), size)
}

// readZip64End returns the values of the zip64 end record that the locator before the end record at endOff points
// to. Without a locator it returns the values of the end record, as archive/zip does.
func readZip64End(r io.ReaderAt, endOff, count, dirSize, dirOff uint64) (uint64, uint64, uint64, uint64, error) {
	if endOff < zip64LocatorLen || endOff > math.MaxInt64 {
		return count, dirSize, dirOff, endOff, nil
	}
	loc := make([]byte, zip64LocatorLen)
	if _, err := r.ReadAt(loc, int64(endOff-zip64LocatorLen)); err != nil {
		return 0, 0, 0, 0, fmt.Errorf("read the zip64 locator: %w", err)
	}
	le := binary.LittleEndian
	if le.Uint32(loc) != sigZip64Locator || le.Uint32(loc[4:]) != 0 || le.Uint32(loc[16:]) != 1 {
		return count, dirSize, dirOff, endOff, nil
	}
	at := le.Uint64(loc[8:])
	if at > endOff-zip64LocatorLen || endOff-zip64LocatorLen-at < zip64EndLen || at > math.MaxInt64 {
		return 0, 0, 0, 0, fmt.Errorf("%w: the zip64 end record is outside the archive", errDirectory)
	}
	z := make([]byte, zip64EndLen)
	if _, err := r.ReadAt(z, int64(at)); err != nil {
		return 0, 0, 0, 0, fmt.Errorf("read the zip64 end record: %w", err)
	}
	if le.Uint32(z) != sigZip64End {
		return 0, 0, 0, 0, fmt.Errorf("%w: no zip64 end record where the locator points", errDirectory)
	}
	return le.Uint64(z[32:]), le.Uint64(z[40:]), le.Uint64(z[48:]), at, nil
}

// walkDirectory counts the directory headers from off on, as archive/zip reads them, and refuses more entries or
// bytes than the limits. It counts a header before archive/zip would refuse its data, so its counts are an upper
// bound of what archive/zip keeps.
func walkDirectory(r io.ReaderAt, off, size int64) error {
	br := bufio.NewReader(io.NewSectionReader(r, off, size-off))
	h := make([]byte, headerLen)
	le := binary.LittleEndian
	n, read := 0, 0
	for {
		if _, err := io.ReadFull(br, h); err != nil || le.Uint32(h) != sigHeader {
			return nil
		}
		rest := int(le.Uint16(h[28:])) + int(le.Uint16(h[30:])) + int(le.Uint16(h[32:]))
		n++
		read += headerLen + rest
		switch {
		case n > maxArchiveEntries:
			return fmt.Errorf("the central directory has more than %d entries", maxArchiveEntries)
		case read > maxDirectorySize:
			return fmt.Errorf("the central directory has more than %d bytes", maxDirectorySize)
		}
		if _, err := br.Discard(rest); err != nil {
			return nil
		}
	}
}
