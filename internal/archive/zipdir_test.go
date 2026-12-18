// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package archive

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"math"
	"slices"
	"testing"
)

// zip64Layout is a zip of one entry whose declared size needs zip64, so archive/zip writes the zip64 end record and
// its locator. The offsets name the records.
type zip64Layout struct {
	data                    []byte
	central, rec, loc, eocd int
}

func buildZip64(tb testing.TB) zip64Layout {
	text := []byte("hello")
	b := buildZip(tb, rawDeflate(tb, "a", text, 1<<40, crc32.ChecksumIEEE(text)))
	l := zip64Layout{data: b, eocd: len(b) - zipEndLen}
	l.loc = l.eocd - zipLocatorLen
	l.rec = l.loc - zipEnd64Len
	l.central = int(binary.LittleEndian.Uint32(b[l.eocd+16:]))
	if le32(b[l.rec:]) != zipEnd64Sig || le32(b[l.central:]) != zipCentralSig {
		tb.Fatal("unexpected zip64 layout")
	}
	return l
}

// put writes a little-endian value of the size of v at off.
func put(b []byte, off int, v any) {
	switch v := v.(type) {
	case uint16:
		binary.LittleEndian.PutUint16(b[off:], v)
	case uint32:
		binary.LittleEndian.PutUint32(b[off:], v)
	case uint64:
		binary.LittleEndian.PutUint64(b[off:], v)
	}
}

// zipWithExtra is a zip of one stored entry whose central and local headers carry extra.
func zipWithExtra(tb testing.TB, extra []byte) []byte {
	text := []byte("hello")
	return buildZip(tb, zipEntry{raw: true, body: text, hdr: zip.FileHeader{Name: "a", Method: zip.Store,
		CRC32: crc32.ChecksumIEEE(text), CompressedSize64: 5, UncompressedSize64: 5, Extra: extra}})
}

// sentinelOffset sets the local header offset of the first central header to its largest value, which moves it
// into the zip64 extra field.
func sentinelOffset(b []byte) []byte {
	central := int(binary.LittleEndian.Uint32(b[len(b)-zipEndLen+16:]))
	put(b, central+42, uint32(zipMaxUint32))
	return b
}

func extraField(id uint16, data []byte) []byte {
	b := make([]byte, 4, 4+len(data))
	put(b, 0, id)
	put(b, 2, uint16(len(data)))
	return append(b, data...)
}

func TestScanZipDirectory(t *testing.T) {
	offset0 := make([]byte, 8)
	tests := []struct {
		name string
		data func(tb testing.TB) []byte
		want error
	}{
		{"zip64 records", func(tb testing.TB) []byte { return buildZip64(tb).data }, nil},
		{"zip64 values in use", func(tb testing.TB) []byte {
			l := buildZip64(tb)
			put(l.data, l.eocd+8, uint16(zipMaxUint16))
			put(l.data, l.eocd+10, uint16(zipMaxUint16))
			put(l.data, l.eocd+12, uint32(zipMaxUint32))
			put(l.data, l.eocd+16, uint32(zipMaxUint32))
			return l.data
		}, nil},
		{"end record on two disks", mutate64(func(l zip64Layout) { l.data[l.eocd+4] = 1 }), errZipDisks},
		{"locator disk", mutate64(func(l zip64Layout) { l.data[l.loc+4] = 1 }), errZipDisks},
		{"locator disk count", mutate64(func(l zip64Layout) { l.data[l.loc+16] = 2 }), errZipDisks},
		{"locator points past itself", mutate64(func(l zip64Layout) { put(l.data, l.loc+8, uint64(l.loc)) }), errZipEnd64},
		{"zip64 signature", mutate64(func(l zip64Layout) { l.data[l.rec] = 0 }), errZipEnd64},
		{"zip64 record size", mutate64(func(l zip64Layout) { put(l.data, l.rec+4, uint64(40)) }), errZipEnd64},
		{"zip64 disk", mutate64(func(l zip64Layout) { l.data[l.rec+16] = 1 }), errZipDisks},
		{"zip64 count differs", mutate64(func(l zip64Layout) {
			put(l.data, l.rec+24, uint64(2))
			put(l.data, l.rec+32, uint64(2))
		}), errZipEnd64},
		{"central signature", mutate64(func(l zip64Layout) { l.data[l.central] = 0 }), errZipDirectory},
		{"central name past the directory", mutate64(func(l zip64Layout) { put(l.data, l.central+28, uint16(200)) }),
			errZipDirectory},
		{"more records than the directory holds", mutate64(func(l zip64Layout) {
			put(l.data, l.eocd+8, uint16(2))
			put(l.data, l.eocd+10, uint16(2))
			put(l.data, l.rec+24, uint64(2))
			put(l.data, l.rec+32, uint64(2))
		}), errZipDirectory},
		{"zip64 field without an offset", mutate64(func(l zip64Layout) { put(l.data, l.central+42, uint32(zipMaxUint32)) }),
			errZipOffset},
		{"offset in the zip64 field", func(tb testing.TB) []byte {
			return sentinelOffset(zipWithExtra(tb, extraField(zip64ExtraID, offset0)))
		}, nil},
		{"zip64 field after another field", func(tb testing.TB) []byte {
			extra := append(extraField(0x9999, []byte("x")), extraField(zip64ExtraID, offset0)...)
			return sentinelOffset(zipWithExtra(tb, extra))
		}, nil},
		{"no zip64 field", func(tb testing.TB) []byte {
			return sentinelOffset(zipWithExtra(tb, extraField(0x9999, offset0)))
		}, errZipOffset},
		{"truncated extra field", func(tb testing.TB) []byte {
			extra := extraField(zip64ExtraID, offset0)
			put(extra, 2, uint16(9))
			return sentinelOffset(zipWithExtra(tb, extra))
		}, errZipOffset},
		{"offset past the input", func(tb testing.TB) []byte {
			b := buildZip(tb, zfile("a", "x"))
			put(b, int(binary.LittleEndian.Uint32(b[len(b)-zipEndLen+16:]))+42, uint32(1<<30))
			return b
		}, errZipOffset},
		{"too short", func(testing.TB) []byte { return []byte("PK") }, errZipNoEnd},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := tt.data(t)
			offsets, err := scanZipDirectory(bytes.NewReader(data), int64(len(data)), 8)
			if !errors.Is(err, tt.want) {
				t.Fatalf("scanZipDirectory error = %v, want %v", err, tt.want)
			}
			if err == nil && !slices.Equal(offsets, []int64{0}) {
				t.Errorf("scanZipDirectory offsets = %v, want [0]", offsets)
			}
		})
	}
}

func mutate64(edit func(l zip64Layout)) func(tb testing.TB) []byte {
	return func(tb testing.TB) []byte {
		l := buildZip64(tb)
		edit(l)
		return l.data
	}
}

// TestWalkZipExtraOffset walks an entry whose local header offset is in the zip64 extra field, as archive/zip
// reads it too.
func TestWalkZipExtraOffset(t *testing.T) {
	data := sentinelOffset(zipWithExtra(t, extraField(zip64ExtraID, make([]byte, 8))))
	var seen []string
	if err := WalkZip(context.Background(), bytes.NewReader(data), int64(len(data)), testLimits(), readAll(&seen)); err != nil {
		t.Fatalf("WalkZip error = %v", err)
	}
	if !slices.Equal(seen, []string{"a=hello"}) {
		t.Errorf("WalkZip saw %q", seen)
	}
}

// centralZip builds a central directory from records and an end record whose 16-bit count is len mod 65536.
func centralZip(records [][]byte) []byte {
	dir := bytes.Join(records, nil)
	end := make([]byte, zipEndLen)
	put(end, 0, uint32(zipEndSig))
	put(end, 8, uint16(len(records)))
	put(end, 10, uint16(len(records)))
	put(end, 12, uint32(len(dir)))
	return append(dir, end...)
}

// centralZip64 is centralZip with zip64 end records, so the count is not cut to 16 bits.
func centralZip64(records [][]byte) []byte {
	dir := bytes.Join(records, nil)
	rec := make([]byte, zipEnd64Len)
	put(rec, 0, uint32(zipEnd64Sig))
	put(rec, 4, uint64(zipEnd64Fixed))
	put(rec, 24, uint64(len(records)))
	put(rec, 32, uint64(len(records)))
	put(rec, 40, uint64(len(dir)))
	loc := make([]byte, zipLocatorLen)
	put(loc, 0, uint32(zipLocator64))
	put(loc, 8, uint64(len(dir)))
	put(loc, 16, uint32(1))
	end := make([]byte, zipEndLen)
	put(end, 0, uint32(zipEndSig))
	put(end, 8, uint16(zipMaxUint16))
	put(end, 10, uint16(zipMaxUint16))
	put(end, 12, uint32(zipMaxUint32))
	put(end, 16, uint32(zipMaxUint32))
	return bytes.Join([][]byte{dir, rec, loc, end}, nil)
}

// shortZip64Record is a central record whose size field moves into a zip64 field that is too short. archive/zip
// stops reading the directory at it.
func shortZip64Record() []byte {
	rec := make([]byte, zipCentralLen)
	put(rec, 0, uint32(zipCentralSig))
	put(rec, 24, uint32(zipMaxUint32))
	put(rec, 30, uint16(4))
	return append(rec, extraField(zip64ExtraID, nil)...)
}

// TestWalkZipDirectoryDisagrees covers archives where archive/zip reads fewer records than the scan found.
func TestWalkZipDirectoryDisagrees(t *testing.T) {
	empty := make([]byte, zipCentralLen)
	put(empty, 0, uint32(zipCentralSig))
	many := make([][]byte, 65537)
	for i := range many {
		many[i] = empty
	}
	many[1] = shortZip64Record()
	lim := testLimits()
	lim.MaxEntries = 70000
	lim.MaxInputSize = 8 << 20
	for name, data := range map[string][]byte{
		"archive/zip fails":            centralZip([][]byte{empty, shortZip64Record()}),
		"archive/zip reads 1 of 65537": centralZip64(many),
	} {
		t.Run(name, func(t *testing.T) {
			err := WalkZip(context.Background(), bytes.NewReader(data), int64(len(data)), lim, readAll(new([]string)))
			if kind(err) != "rule:"+RuleFormat {
				t.Errorf("WalkZip error = %v, want a format error", err)
			}
		})
	}
}

// failingAt fails the nth ReadAt and every one after it.
type failingAt struct {
	r     io.ReaderAt
	n     int
	calls int
}

var errRead = errors.New("read failed")

func (f *failingAt) ReadAt(p []byte, off int64) (int, error) {
	f.calls++
	if f.calls >= f.n {
		return 0, errRead
	}
	return f.r.ReadAt(p, off)
}

// TestZipReadErrors fails each read of the scan and of the local header check in turn.
func TestZipReadErrors(t *testing.T) {
	for _, data := range [][]byte{
		buildZip64(t).data,
		sentinelOffset(zipWithExtra(t, extraField(zip64ExtraID, make([]byte, 8)))),
	} {
		for n := 1; n < 12; n++ {
			r := &failingAt{r: bytes.NewReader(data), n: n}
			err := WalkZip(context.Background(), r, int64(len(data)), testLimits(), readAll(new([]string)))
			if err != nil && !errors.Is(err, errRead) && kind(err) == "other" {
				t.Errorf("read %d fails: WalkZip error = %v", n, err)
			}
		}
	}
	var buf [4]byte
	if err := readFull(bytes.NewReader([]byte("ab")), buf[:], 0); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("readFull of a short input = %v, want io.ErrUnexpectedEOF", err)
	}
	m, err := newMeter(context.Background(), testLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (inputReaderAt{m: m, r: bytes.NewReader(nil)}).ReadAt(buf[:], -1); !errors.Is(err, errNegativeOffset) {
		t.Errorf("ReadAt at -1 = %v, want errNegativeOffset", err)
	}
}

func TestSatAdd(t *testing.T) {
	if got := satAdd(math.MaxInt64-1, 2); got != math.MaxInt64 {
		t.Errorf("satAdd over the largest int64 = %d", got)
	}
	if got := satAdd(1, 2); got != 3 {
		t.Errorf("satAdd(1, 2) = %d", got)
	}
}
