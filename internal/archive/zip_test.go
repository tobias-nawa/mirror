// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package archive

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// zipCase builds one zip for TestWalkZip.
type zipCase struct {
	name string
	data func(tb testing.TB) []byte
	lim  func(l *Limits)
	want string
	seen []string
}

func zipOf(entries ...zipEntry) func(tb testing.TB) []byte {
	return func(tb testing.TB) []byte { return buildZip(tb, entries...) }
}

func withMode(e zipEntry, mode fs.FileMode) zipEntry {
	e.hdr.SetMode(mode)
	return e
}

func withFlags(e zipEntry, flags uint16) zipEntry {
	e.hdr.Flags |= flags
	return e
}

// rawDeflate is an entry whose header declares size and crc, whatever the data holds.
func rawDeflate(tb testing.TB, name string, data []byte, size uint64, crc uint32) zipEntry {
	body := deflate(tb, data)
	return zipEntry{raw: true, body: body, hdr: zip.FileHeader{
		Name: name, Method: zip.Deflate, CRC32: crc,
		CompressedSize64: uint64(len(body)), UncompressedSize64: size,
	}}
}

func rawZip(build func(tb testing.TB) zipEntry) func(tb testing.TB) []byte {
	return func(tb testing.TB) []byte { return buildZip(tb, build(tb)) }
}

func manyFiles(n int) []zipEntry {
	var entries []zipEntry
	for i := range n {
		entries = append(entries, zfile(fmt.Sprintf("f%d", i), "x"))
	}
	return entries
}

func zipCases() []zipCase {
	return append(zipEntryCases(), zipStructureCases()...)
}

// zipEntryCases break the limits and the rules of single entries.
func zipEntryCases() []zipCase {
	zeros := make([]byte, 4<<20)
	large := bytes.Repeat([]byte("a"), 900<<10)
	text := []byte("hello")
	return []zipCase{
		{name: "files and a directory", data: zipOf(zdir("m/"), zfile("m/go.mod", "module m\n"), zfile("m/a.go", "package m\n")),
			seen: []string{"m/=", "m/go.mod=module m\n", "m/a.go=package m\n"}},
		{name: "stored file", data: zipOf(zipEntry{hdr: zip.FileHeader{Name: "a", Method: zip.Store}, body: text}),
			seen: []string{"a=hello"}},
		{name: "empty zip", data: zipOf()},
		{name: "too many entries", data: zipOf(manyFiles(9)...), want: "limit:" + LimitEntries},
		{name: "zip bomb", data: zipOf(zipEntry{hdr: zip.FileHeader{Name: "bomb", Method: zip.Deflate}, body: zeros}),
			want: "limit:" + LimitEntrySize},
		{name: "total size", data: zipOf(
			zipEntry{hdr: zip.FileHeader{Name: "a", Method: zip.Deflate}, body: large},
			zipEntry{hdr: zip.FileHeader{Name: "b", Method: zip.Deflate}, body: large},
			zipEntry{hdr: zip.FileHeader{Name: "c", Method: zip.Deflate}, body: large}),
			want: "limit:" + LimitTotalSize},
		{name: "input size", data: zipOf(zfile("a", "x")), lim: func(l *Limits) { l.MaxInputSize = 16 },
			want: "limit:" + LimitInputSize},
		{name: "header size too small", want: "rule:" + RuleFormat, data: rawZip(func(tb testing.TB) zipEntry {
			return rawDeflate(tb, "a", large, 10, crc32.ChecksumIEEE(large))
		})},
		{name: "header size too large", want: "rule:" + RuleFormat, data: rawZip(func(tb testing.TB) zipEntry {
			return rawDeflate(tb, "a", text, 1000, crc32.ChecksumIEEE(text))
		})},
		{name: "header size over the limit", want: "limit:" + LimitEntrySize, data: rawZip(func(tb testing.TB) zipEntry {
			return rawDeflate(tb, "a", text, 1<<40, crc32.ChecksumIEEE(text))
		})},
		{name: "wrong checksum", want: "rule:" + RuleFormat, data: rawZip(func(tb testing.TB) zipEntry {
			return rawDeflate(tb, "a", text, uint64(len(text)), 1)
		})},
		{name: "dot dot", data: zipOf(zfile("../evil", "x")), want: "rule:" + RuleNameDotDot},
		{name: "dot dot inside", data: zipOf(zfile("a/../../evil", "x")), want: "rule:" + RuleNameDotDot},
		{name: "absolute", data: zipOf(zfile("/etc/cron.d/x", "x")), want: "rule:" + RuleNameAbsolute},
		{name: "drive letter", data: zipOf(zfile("C:/Windows/x", "x")), want: "rule:" + RuleNameDrive},
		{name: "backslash", data: zipOf(zfile(`a\..\..\x`, "x")), want: "rule:" + RuleNameBackslash},
		{name: "NUL", data: zipOf(zfile("a\x00.go", "x")), want: "rule:" + RuleNameControl},
		{name: "empty name", data: zipOf(zfile("", "x")), want: "rule:" + RuleNameEmpty},
		{name: "not clean", data: zipOf(zfile("a//b", "x")), want: "rule:" + RuleNameNotClean},
		{name: "duplicate", data: zipOf(zfile("a", "1"), zfile("a", "2")), want: "rule:" + RuleDuplicate},
		{name: "duplicate in case", data: zipOf(zfile("LICENSE", "1"), zfile("license", "2")), want: "rule:" + RuleDuplicate},
		{name: "duplicate kelvin", data: zipOf(zfile("\u212a", "1"), zfile("k", "2")), want: "rule:" + RuleDuplicate},
		{name: "file and directory", data: zipOf(zfile("a", "1"), zdir("a/")), want: "rule:" + RuleDuplicate},
		{name: "symlink", data: zipOf(withMode(zfile("link", "/etc/passwd"), fs.ModeSymlink|0o777)),
			want: "rule:" + RuleNonRegular},
		{name: "device", data: zipOf(withMode(zfile("dev", ""), fs.ModeDevice|0o600)), want: "rule:" + RuleNonRegular},
		{name: "named pipe", data: zipOf(withMode(zfile("fifo", ""), fs.ModeNamedPipe|0o600)), want: "rule:" + RuleNonRegular},
		{name: "directory mode without slash", data: zipOf(withMode(zfile("d", ""), fs.ModeDir|0o755)),
			want: "rule:" + RuleNonRegular},
		{name: "symlink directory", data: zipOf(withMode(zdir("d/"), fs.ModeSymlink|0o777)), want: "rule:" + RuleNonRegular},
		{name: "directory with content", want: "rule:" + RuleDirContent, data: zipOf(zipEntry{raw: true,
			hdr: zip.FileHeader{Name: "d/", UncompressedSize64: 5}})},
		{name: "encrypted", data: zipOf(withFlags(zfile("a", "x"), 0x1)), want: "rule:" + RuleEncrypted},
		{name: "strong encryption", data: zipOf(withFlags(zfile("a", "x"), 0x40)), want: "rule:" + RuleEncrypted},
		{name: "unsupported method", want: "rule:" + RuleMethod, data: zipOf(zipEntry{raw: true, body: text,
			hdr: zip.FileHeader{Name: "a", Method: 12, CompressedSize64: 5, UncompressedSize64: 5}})},
		{name: "truncated", want: "rule:" + RuleFormat, data: func(tb testing.TB) []byte {
			b := buildZip(tb, zfile("a", "hello"), zfile("b", "world"))
			return b[:len(b)/2]
		}},
		{name: "bad local header", want: "rule:" + RuleLocalHeader, data: func(tb testing.TB) []byte {
			b := buildZip(tb, zfile("a", "hello"))
			b[0] = 'X'
			return b
		}},
		{name: "not a zip", data: func(testing.TB) []byte { return []byte("hello") }, want: "rule:" + RuleFormat},
	}
}

// zipStructureCases break the structure of a zip around the entries: local headers and the central directory.
func zipStructureCases() []zipCase {
	return []zipCase{
		{name: "local name differs", data: patchZip(30, "../x.txt"), want: "rule:" + RuleLocalHeader},
		{name: "local flags differ", data: patchZip(6, "\x02"), want: "rule:" + RuleLocalHeader},
		{name: "local method differs", data: patchZip(8, "\x00"), want: "rule:" + RuleLocalHeader},
		{name: "local name length differs", data: patchZip(26, "\x07"), want: "rule:" + RuleLocalHeader},
		{name: "comment", data: func(tb testing.TB) []byte {
			var buf bytes.Buffer
			w := zip.NewWriter(&buf)
			if err := w.SetComment("built by a test"); err != nil {
				tb.Fatal(err)
			}
			if err := w.Close(); err != nil {
				tb.Fatal(err)
			}
			return buf.Bytes()
		}},
		{name: "data after the end record", want: "rule:" + RuleFormat, data: func(tb testing.TB) []byte {
			return append(buildZip(tb, zfile("good.txt", "hello")), "hidden"...)
		}},
		{name: "data before the first entry", want: "rule:" + RuleFormat, data: func(tb testing.TB) []byte {
			return append([]byte("#!/bin/sh\n"), buildZip(tb, zfile("good.txt", "hello"))...)
		}},
		{name: "more records than the end record counts", want: "rule:" + RuleFormat, data: func(tb testing.TB) []byte {
			b := buildZip(tb, zfile("a", "1"), zfile("b", "2"))
			end := len(b) - zipEndLen
			b[end+8], b[end+10] = 1, 1
			return b
		}},
		{name: "records over the entry limit", data: func(testing.TB) []byte { return centralOnlyZip(9) },
			want: "limit:" + LimitEntries},
		{name: "records past the count mod 65536", want: "rule:" + RuleFormat,
			data: func(testing.TB) []byte { return centralOnlyZip(65536 + 1) }, lim: func(l *Limits) { l.MaxInputSize = 8 << 20 }},
	}
}

func TestWalkZip(t *testing.T) {
	for _, tt := range zipCases() {
		t.Run(tt.name, func(t *testing.T) {
			data := tt.data(t)
			lim := testLimits()
			if tt.lim != nil {
				tt.lim(&lim)
			}
			var seen []string
			err := WalkZip(context.Background(), bytes.NewReader(data), int64(len(data)), lim, readAll(&seen))
			if got := kind(err); got != tt.want {
				t.Fatalf("WalkZip error = %v (%s), want %s", err, got, tt.want)
			}
			if tt.want == "" && !slices.Equal(seen, tt.seen) {
				t.Errorf("WalkZip saw %q, want %q", seen, tt.seen)
			}
		})
	}
}

func TestWalkZipStops(t *testing.T) {
	data := buildZip(t, zfile("a", "hello"), zfile("b", "world"))
	boom := errors.New("boom")
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	tests := []struct {
		name  string
		clock bool
		ctx   context.Context
		lim   Limits
		r     io.ReaderAt
		size  int64
		fn    WalkFunc
		want  error
		kind  string
	}{
		{name: "callback error", ctx: context.Background(), lim: testLimits(), r: bytes.NewReader(data),
			size: int64(len(data)), fn: func(Entry, io.Reader) error { return boom }, want: boom, kind: "other"},
		{name: "canceled", ctx: canceled, lim: testLimits(), r: bytes.NewReader(data), size: int64(len(data)),
			want: context.Canceled, kind: "other"},
		{name: "time", clock: true, ctx: context.Background(), lim: testLimits(),
			r: bytes.NewReader(data), size: int64(len(data)),
			kind: "limit:" + LimitTime},
		{name: "input error", ctx: context.Background(), lim: testLimits(), r: failingReader{boom}, size: 100,
			want: boom, kind: "other"},
		{name: "negative size", ctx: context.Background(), lim: testLimits(), r: bytes.NewReader(data), size: -1,
			kind: "rule:" + RuleFormat},
		{name: "invalid limits", ctx: context.Background(), lim: Limits{}, r: bytes.NewReader(data),
			size: int64(len(data)), kind: "other"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.clock {
				stepClock(t)
			}
			fn := tt.fn
			if fn == nil {
				fn = func(Entry, io.Reader) error { return nil }
			}
			err := WalkZip(tt.ctx, tt.r, tt.size, tt.lim, fn)
			if got := kind(err); got != tt.kind {
				t.Fatalf("WalkZip error = %v (%s), want %s", err, got, tt.kind)
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Errorf("WalkZip error = %v, want it to wrap %v", err, tt.want)
			}
		})
	}
}

// TestWalkZipDrains checks that the walk reads what the callback left, so that a callback that reads nothing
// still gets the checksum error and the error that it dropped.
func TestWalkZipDrains(t *testing.T) {
	text := []byte("hello")
	data := buildZip(t, rawDeflate(t, "a", text, uint64(len(text)), 1))
	err := WalkZip(context.Background(), bytes.NewReader(data), int64(len(data)), testLimits(),
		func(Entry, io.Reader) error { return nil })
	if got := kind(err); got != "rule:"+RuleFormat {
		t.Fatalf("WalkZip error = %v, want a format error", err)
	}

	data = buildZip(t, zfile("a", strings.Repeat("x", 100)))
	err = WalkZip(context.Background(), bytes.NewReader(data), int64(len(data)), testLimits(),
		func(_ Entry, content io.Reader) error {
			buf := make([]byte, 10)
			_, _ = content.Read(buf)
			return nil
		})
	if err != nil {
		t.Fatalf("WalkZip error = %v, want nil after a partial read", err)
	}
}

// patchZip builds a zip with one entry "good.txt" and overwrites its local header at off.
func patchZip(off int, with string) func(tb testing.TB) []byte {
	return func(tb testing.TB) []byte {
		b := buildZip(tb, zfile("good.txt", "hello"))
		if string(b[30:38]) != "good.txt" {
			tb.Fatal("unexpected zip layout")
		}
		copy(b[off:], with)
		return b
	}
}

// centralOnlyZip is n central directory records of 46 bytes with empty names and an end record whose 16-bit count
// is n mod 65536, as archive/zip compares it.
func centralOnlyZip(n int) []byte {
	var b bytes.Buffer
	rec := make([]byte, 46)
	binary.LittleEndian.PutUint32(rec, 0x02014b50)
	for range n {
		b.Write(rec)
	}
	end := make([]byte, zipEndLen)
	binary.LittleEndian.PutUint32(end, 0x06054b50)
	binary.LittleEndian.PutUint16(end[8:], uint16(n))
	binary.LittleEndian.PutUint16(end[10:], uint16(n))
	binary.LittleEndian.PutUint32(end[12:], uint32(n*46))
	b.Write(end)
	return b.Bytes()
}

// TestZipDirectoryMemory checks that a central directory of a million empty records is refused before archive/zip
// allocates a File for each.
func TestZipDirectoryMemory(t *testing.T) {
	data := centralOnlyZip(1 << 20)
	lim := testLimits()
	lim.MaxInputSize = 1 << 30
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	err := WalkZip(context.Background(), bytes.NewReader(data), int64(len(data)), lim, readAll(new([]string)))
	runtime.ReadMemStats(&after)
	if kind(err) != "rule:"+RuleFormat {
		t.Errorf("WalkZip error = %v, want a format error", err)
	}
	// The 46 MiB input is allocated before the measurement; the walk itself may use the 65 KiB search window.
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 1<<20 {
		t.Errorf("WalkZip allocated %d bytes for %d MiB of records, want at most 1 MiB", alloc, len(data)>>20)
	}
}
