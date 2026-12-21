// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// smallZip returns a zip archive with n empty entries.
func smallZip(t testing.TB, n int) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i := range n {
		if _, err := zw.Create(fmt.Sprintf("MAL-%d.json", i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// zip64Tail returns an end record that points to a zip64 end record, after a locator, with the given values.
func zip64Tail(at, count, dirSize, dirOff uint64) []byte {
	le := binary.LittleEndian
	z := make([]byte, zip64EndLen)
	le.PutUint32(z, sigZip64End)
	le.PutUint64(z[32:], count)
	le.PutUint64(z[40:], dirSize)
	le.PutUint64(z[48:], dirOff)
	loc := make([]byte, zip64LocatorLen)
	le.PutUint32(loc, sigZip64Locator)
	le.PutUint64(loc[8:], at)
	le.PutUint32(loc[16:], 1)
	end := make([]byte, endLen)
	le.PutUint32(end, sigEnd)
	le.PutUint16(end[10:], 0xffff)
	le.PutUint32(end[12:], 0xffffffff)
	le.PutUint32(end[16:], 0xffffffff)
	return append(append(z, loc...), end...)
}

// patch returns a copy of b with v written at off from its end.
func patch(b []byte, off int, v any) []byte {
	out := bytes.Clone(b)
	var w bytes.Buffer
	_ = binary.Write(&w, binary.LittleEndian, v)
	copy(out[len(out)-off:], w.Bytes())
	return out
}

func TestCheckDirectory(t *testing.T) {
	t.Parallel()
	good := smallZip(t, 3)
	dirSize := binary.LittleEndian.Uint32(good[len(good)-10:])
	dirOff := uint64(len(good) - endLen - int(dirSize))
	// The directory of good, then a zip64 end record that claims 2^40 entries.
	huge := append(bytes.Clone(good[:len(good)-endLen]), zip64Tail(uint64(len(good)-endLen), 1<<40,
		uint64(dirSize), dirOff)...)
	cases := []struct {
		name string
		data []byte
		want string
	}{
		{"short", []byte("PK"), "not a zip file"},
		{"comment", append(patch(good, 2, uint16(1)), 'x'), "without a comment"},
		{"zip64 huge count", huge, "names 1099511627776 entries"},
		{"directory too large", patch(good, 10, uint32(maxDirectorySize+1)), "the limit is"},
		{"data between", patch(good, 6, uint32(dirOff-1)), "does not end where"},
		{"zip64 outside", append(bytes.Clone(good[:len(good)-endLen]), zip64Tail(1<<62, 3, uint64(dirSize),
			dirOff)...), "outside the archive"},
		{"zip64 signature", patch(huge, endLen+zip64LocatorLen+zip64EndLen, uint32(0)), "no zip64 end record"},
	}
	for _, c := range cases {
		err := checkDirectory(bytes.NewReader(c.data), int64(len(c.data)))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	if err := checkDirectory(bytes.NewReader(good), int64(len(good))); err != nil {
		t.Errorf("a good archive: %v", err)
	}
	// An end record that claims 0xffff entries without a zip64 locator keeps its values, as archive/zip does.
	if err := checkDirectory(bytes.NewReader(patch(good, 12, uint16(0xffff))), int64(len(good))); err != nil {
		t.Errorf("0xffff without a locator: %v", err)
	}
	if err := checkDirectory(failingReader{}, 100); err == nil {
		t.Error("a failing read passed")
	}
}

type failingReader struct{}

func (failingReader) ReadAt([]byte, int64) (int, error) { return 0, errors.New("broken") }

func TestCheckDirectoryZip64(t *testing.T) {
	// archive/zip writes a zip64 end record for 65,535 entries or more, as the export does for npm.
	big := smallZip(t, 1<<16)
	if err := checkDirectory(bytes.NewReader(big), int64(len(big))); err != nil {
		t.Errorf("a zip64 archive: %v", err)
	}
	old := maxArchiveEntries
	t.Cleanup(func() { maxArchiveEntries = old })
	maxArchiveEntries = 1 << 15
	if err := checkDirectory(bytes.NewReader(big), int64(len(big))); err == nil ||
		!strings.Contains(err.Error(), "names 65536 entries") {
		t.Errorf("a zip64 archive over the limit: %v", err)
	}
}

func TestWalkDirectory(t *testing.T) {
	good := smallZip(t, 3)
	oldEntries, oldSize := maxArchiveEntries, maxDirectorySize
	t.Cleanup(func() { maxArchiveEntries, maxDirectorySize = oldEntries, oldSize })

	// The end record claims one entry; archive/zip reads all three headers, and so does the walk.
	maxArchiveEntries = 2
	err := checkDirectory(bytes.NewReader(patch(good, 12, uint16(1))), int64(len(good)))
	if err == nil || !strings.Contains(err.Error(), "more than 2 entries") {
		t.Errorf("more headers than the end record names: %v", err)
	}
	maxArchiveEntries = oldEntries

	// A header whose comment reaches past the directory makes the walk read more than the directory.
	dirSize := int(binary.LittleEndian.Uint32(good[len(good)-10:]))
	maxDirectorySize = dirSize + 10
	last := bytes.LastIndex(good, []byte{0x50, 0x4b, 0x01, 0x02})
	long := bytes.Clone(good)
	binary.LittleEndian.PutUint16(long[last+32:], 100)
	if err := checkDirectory(bytes.NewReader(long), int64(len(long))); err == nil ||
		!strings.Contains(err.Error(), "more than") {
		t.Errorf("a header past the directory: %v", err)
	}
}

// tailReader fails every read that starts before from.
type tailReader struct {
	data []byte
	from int64
}

func (r tailReader) ReadAt(p []byte, off int64) (int, error) {
	if off < r.from {
		return 0, errors.New("broken")
	}
	return bytes.NewReader(r.data).ReadAt(p, off)
}

func TestCheckDirectoryReadFails(t *testing.T) {
	big := smallZip(t, 1<<16)
	n := int64(len(big))
	for _, from := range []int64{n - endLen, n - endLen - zip64LocatorLen} {
		if err := checkDirectory(tailReader{big, from}, n); err == nil {
			t.Errorf("a read before %d failed and the check passed", n-from)
		}
	}
	// An end record at the start of the data has no room for a locator.
	tiny := zip64Tail(0, 1, 0, 0)[zip64EndLen+zip64LocatorLen:]
	if err := checkDirectory(bytes.NewReader(tiny), int64(len(tiny))); err == nil {
		t.Error("an archive of an end record alone passed")
	}
	// A header that names more data than the file has ends the walk; archive/zip then refuses the archive.
	good := smallZip(t, 1)
	last := bytes.LastIndex(good, []byte{0x50, 0x4b, 0x01, 0x02})
	binary.LittleEndian.PutUint16(good[last+32:], 0xffff)
	if err := walkDirectory(bytes.NewReader(good), int64(last), int64(len(good))); err != nil {
		t.Errorf("walk = %v", err)
	}
}

// FuzzCheckDirectory checks that archive/zip keeps no more entries than the limit for an archive that
// checkDirectory passes.
func FuzzCheckDirectory(f *testing.F) {
	f.Add(smallZip(f, 3))
	f.Add(zip64Tail(0, 1, 0, 0))
	f.Fuzz(func(t *testing.T, data []byte) {
		old := maxArchiveEntries
		maxArchiveEntries = 4
		defer func() { maxArchiveEntries = old }()
		if checkDirectory(bytes.NewReader(data), int64(len(data))) != nil {
			return
		}
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err == nil && len(zr.File) > maxArchiveEntries {
			t.Fatalf("archive/zip read %d entries after the check passed", len(zr.File))
		}
	})
}
