// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package archive

import (
	"archive/zip"
	"encoding/binary"
	"errors"
	"io"
)

// Record layouts of APPNOTE.TXT (https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT): 4.3.7 local file
// header, 4.3.12 central directory header, 4.3.14 zip64 end of central directory record, 4.3.15 its locator, and
// 4.3.16 end of central directory record. Lengths are the fixed parts.
const (
	zipLocalSig    = 0x04034b50
	zipLocalLen    = 30
	zipCentralSig  = 0x02014b50
	zipCentralLen  = 46
	zipEnd64Sig    = 0x06064b50
	zipEnd64Len    = 56
	zipLocator64   = 0x07064b50
	zipLocatorLen  = 20
	zipEndSig      = 0x06054b50
	zipEndLen      = 22
	zip64ExtraID   = 0x0001
	zipSearchLen   = 65 * 1024 // the window archive/zip searches for the end record
	zipMaxUint16   = 0xffff
	zipMaxUint32   = 0xffffffff
	zipEnd64Fixed  = 44 // the zip64 end record without its signature and size fields
	zipEnd64Header = 12
)

var (
	errZipNoEnd     = errors.New("zip: no end of central directory record")
	errZipTrailing  = errors.New("zip: data follows the end of central directory record")
	errZipDisks     = errors.New("zip: the archive spans more than one disk")
	errZipDirectory = errors.New("zip: the central directory does not fill the space its end record declares")
	errZipEnd64     = errors.New("zip: the zip64 end record is invalid")
	errZipOffset    = errors.New("zip: a local header offset is missing or points outside the input")
)

// zipEnd is what the end records declare about the central directory. dirEnd is the offset of the record that
// follows the directory.
type zipEnd struct {
	records, dirSize, dirOffset uint64
	dirEnd                      int64
}

// scanZipDirectory reads the end records and walks the central directory headers before archive/zip does, so that
// a directory with more records than MaxEntries is refused without a File allocated per record. It returns the
// local header offset of every record, in directory order. The directory must fill exactly the space between its
// offset and the end record: no data before the first entry, between the records, or after the end record.
func scanZipDirectory(r io.ReaderAt, size int64, maxEntries int) ([]int64, error) {
	end, err := readZipEnd(r, size)
	if err != nil {
		return nil, err
	}
	if end.records > uint64(maxEntries) {
		return nil, &LimitError{Limit: LimitEntries, Max: int64(maxEntries)}
	}
	if end.dirOffset > uint64(end.dirEnd) || end.dirSize != uint64(end.dirEnd)-end.dirOffset {
		return nil, errZipDirectory
	}
	offsets := make([]int64, 0, end.records)
	var hdr [zipCentralLen]byte
	var extra []byte
	pos := int64(end.dirOffset)
	for range end.records {
		if end.dirEnd-pos < zipCentralLen {
			return nil, errZipDirectory
		}
		if err := readFull(r, hdr[:], pos); err != nil {
			return nil, err
		}
		if le32(hdr[0:]) != zipCentralSig {
			return nil, errZipDirectory
		}
		name, extraLen, comment := int64(le16(hdr[28:])), int64(le16(hdr[30:])), int64(le16(hdr[32:]))
		next := pos + zipCentralLen + name + extraLen + comment
		if next > end.dirEnd {
			return nil, errZipDirectory
		}
		extra = extra[:0]
		if le32(hdr[42:]) == zipMaxUint32 {
			extra = grow(extra, int(extraLen))
			if err := readFull(r, extra, pos+zipCentralLen+name); err != nil {
				return nil, err
			}
		}
		off, err := localOffset(hdr[:], extra, size)
		if err != nil {
			return nil, err
		}
		offsets = append(offsets, off)
		pos = next
	}
	if pos != end.dirEnd {
		return nil, errZipDirectory
	}
	return offsets, nil
}

// readZipEnd finds the end record as archive/zip does, at the last signature in the last 65 KiB, and then requires
// that its comment reaches exactly to the end of the input.
func readZipEnd(r io.ReaderAt, size int64) (zipEnd, error) {
	window := min(size, zipSearchLen)
	buf := make([]byte, window)
	if err := readFull(r, buf, size-window); err != nil {
		return zipEnd{}, err
	}
	p := -1
	for i := len(buf) - zipEndLen; i >= 0; i-- {
		if le32(buf[i:]) == zipEndSig {
			p = i
			break
		}
	}
	if p < 0 {
		return zipEnd{}, errZipNoEnd
	}
	b := buf[p:]
	off := size - window + int64(p)
	if int64(zipEndLen+int(le16(b[20:]))) != size-off {
		return zipEnd{}, errZipTrailing
	}
	if le16(b[4:]) != 0 || le16(b[6:]) != 0 || le16(b[8:]) != le16(b[10:]) {
		return zipEnd{}, errZipDisks
	}
	end := zipEnd{records: uint64(le16(b[10:])), dirSize: uint64(le32(b[12:])), dirOffset: uint64(le32(b[16:])),
		dirEnd: off}
	return readZip64End(r, end)
}

// readZip64End reads the zip64 locator before the end record and the zip64 end record it points to. Without a
// locator, archive/zip keeps the 16-bit and 32-bit values, and so does this function. archive/zip reads the zip64
// record only when a field of the end record holds its largest value, but its writer also writes a zip64 record
// when no field needs it; so every field that is not at its largest value must equal the zip64 value.
func readZip64End(r io.ReaderAt, end zipEnd) (zipEnd, error) {
	locOff := end.dirEnd - zipLocatorLen
	if locOff < 0 {
		return end, nil
	}
	var loc [zipLocatorLen]byte
	if err := readFull(r, loc[:], locOff); err != nil {
		return zipEnd{}, err
	}
	if le32(loc[0:]) != zipLocator64 {
		return end, nil
	}
	if le32(loc[4:]) != 0 || le32(loc[16:]) != 1 {
		return zipEnd{}, errZipDisks
	}
	recOff := le64(loc[8:])
	if recOff > uint64(locOff) || uint64(locOff)-recOff < zipEnd64Len {
		return zipEnd{}, errZipEnd64
	}
	end64, err := readZip64Record(r, int64(recOff), uint64(locOff)-recOff)
	if err != nil {
		return zipEnd{}, err
	}
	if end.records != zipMaxUint16 && end.records != end64.records ||
		end.dirSize != zipMaxUint32 && end.dirSize != end64.dirSize ||
		end.dirOffset != zipMaxUint32 && end.dirOffset != end64.dirOffset {
		return zipEnd{}, errZipEnd64
	}
	return end64, nil
}

// readZip64Record reads the zip64 end record at off, which must fill the length bytes up to the locator.
func readZip64Record(r io.ReaderAt, off int64, length uint64) (zipEnd, error) {
	var rec [zipEnd64Len]byte
	if err := readFull(r, rec[:], off); err != nil {
		return zipEnd{}, err
	}
	// The size field counts the bytes after the first 12.
	if le32(rec[0:]) != zipEnd64Sig || le64(rec[4:]) != length-zipEnd64Header || le64(rec[4:]) < zipEnd64Fixed {
		return zipEnd{}, errZipEnd64
	}
	if le32(rec[16:]) != 0 || le32(rec[20:]) != 0 || le64(rec[24:]) != le64(rec[32:]) {
		return zipEnd{}, errZipDisks
	}
	return zipEnd{records: le64(rec[32:]), dirSize: le64(rec[40:]), dirOffset: le64(rec[48:]), dirEnd: off}, nil
}

// localOffset returns the local header offset of a central header. The 32-bit field holds its largest value when
// the offset is in the zip64 extra field, after the sizes that are there for the same reason (APPNOTE.TXT 4.5.3).
// Only the first zip64 field counts, as in archive/zip.
func localOffset(hdr, extra []byte, size int64) (int64, error) {
	off := uint64(le32(hdr[42:]))
	if off == zipMaxUint32 {
		skip := 0
		for _, field := range []int{24, 20} {
			if le32(hdr[field:]) == zipMaxUint32 {
				skip += 8
			}
		}
		data, ok := zip64Field(extra)
		if !ok || len(data) < skip+8 {
			return 0, errZipOffset
		}
		off = le64(data[skip:])
	}
	if size < zipLocalLen || off > uint64(size-zipLocalLen) {
		return 0, errZipOffset
	}
	return int64(off), nil
}

func zip64Field(extra []byte) ([]byte, bool) {
	for len(extra) >= 4 {
		id, n := le16(extra), int(le16(extra[2:]))
		if len(extra)-4 < n {
			return nil, false
		}
		if id == zip64ExtraID {
			return extra[4 : 4+n], true
		}
		extra = extra[4+n:]
	}
	return nil, false
}

// checkLocalHeader compares the local header of f with its central directory record. Readers that stream a zip
// use the local header, so a name, flags, or method that differ would make them read another archive than mirror.
func checkLocalHeader(r io.ReaderAt, off int64, f *zip.File, name []byte) ([]byte, error) {
	var hdr [zipLocalLen]byte
	if err := readFull(r, hdr[:], off); err != nil {
		return name, err
	}
	n := int(le16(hdr[26:]))
	mismatch := &RuleError{Rule: RuleLocalHeader, Name: f.Name}
	if le32(hdr[0:]) != zipLocalSig || le16(hdr[6:]) != f.Flags || le16(hdr[8:]) != f.Method || n != len(f.Name) {
		return name, mismatch
	}
	name = grow(name, n)
	if err := readFull(r, name, off+zipLocalLen); err != nil {
		return name, err
	}
	// archive/zip finds the data after the local header it reads itself; the offsets must agree.
	data, err := f.DataOffset()
	if string(name) != f.Name || err != nil || data != off+zipLocalLen+int64(n)+int64(le16(hdr[28:])) {
		return name, mismatch
	}
	return name, nil
}

// readFull reads len(p) bytes at off; a short read is a broken archive.
func readFull(r io.ReaderAt, p []byte, off int64) error {
	n, err := r.ReadAt(p, off)
	if n == len(p) {
		return nil
	}
	if err == nil || err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return err
}

// grow returns a buffer of n bytes, reusing b when it is large enough, so that a walk over many records does not
// allocate per record.
func grow(b []byte, n int) []byte {
	if cap(b) < n {
		return make([]byte, n)
	}
	return b[:n]
}

func le16(b []byte) uint16 { return binary.LittleEndian.Uint16(b) }
func le32(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }
func le64(b []byte) uint64 { return binary.LittleEndian.Uint64(b) }
