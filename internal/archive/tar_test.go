// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package archive

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
)

type tarCase struct {
	name string
	data func(tb testing.TB) []byte
	lim  func(l *Limits)
	want string
	seen []string
}

func tarOf(entries ...tarEntry) func(tb testing.TB) []byte {
	return func(tb testing.TB) []byte { return buildTar(tb, entries...) }
}

func tarRaw(blocks ...[]byte) func(tb testing.TB) []byte {
	return func(testing.TB) []byte {
		return bytes.Join(append(slices.Clone(blocks), make([]byte, tarEndSize)), nil)
	}
}

func typed(e tarEntry, flag byte, link string) tarEntry {
	e.hdr.Typeflag = flag
	e.hdr.Linkname = link
	return e
}

// gnuSparseHeader is an old GNU sparse header (type 'S') with an empty sparse map.
func gnuSparseHeader() []byte {
	b := rawTarHeader("sparse", tar.TypeGNUSparse, 0)
	copy(b[257:265], "ustar  \x00")
	copy(b[148:156], "        ")
	sum := 0
	for _, c := range b {
		sum += int(c)
	}
	copy(b[148:156], fmt.Sprintf("%06o\x00 ", sum))
	return b
}

func paxSparse() []byte {
	records := paxRecord("GNU.sparse.numblocks", "1") + paxRecord("GNU.sparse.map", "0,5") +
		paxRecord("GNU.sparse.size", "1000")
	return bytes.Join([][]byte{
		rawTarHeader("pax", tar.TypeXHeader, len(records)), rawTarBlock(records),
		rawTarHeader("sparse", tar.TypeReg, 5), rawTarBlock("hello"),
	}, nil)
}

func cutTar(cut func(b []byte) []byte) func(tb testing.TB) []byte {
	return func(tb testing.TB) []byte { return cut(buildTar(tb, tfile("a", "hello"))) }
}

func tarCases() []tarCase {
	large := strings.Repeat("a", 900<<10)
	bigInput := func(l *Limits) { l.MaxInputSize = 8 << 20 }
	return []tarCase{
		{name: "files and directories", data: tarOf(tdir("package/"), tfile("package/a.js", "x"), tdir("package/lib")),
			seen: []string{"package/=", "package/a.js=x", "package/lib="}},
		{name: "empty tar", data: tarOf()},
		{name: "zero padding after the end", data: func(tb testing.TB) []byte {
			return append(buildTar(tb, tfile("a", "x")), make([]byte, 8192)...)
		}, seen: []string{"a=x"}},
		{name: "too many entries", want: "limit:" + LimitEntries, data: func(tb testing.TB) []byte {
			var entries []tarEntry
			for i := range 9 {
				entries = append(entries, tfile(fmt.Sprintf("f%d", i), "x"))
			}
			return buildTar(tb, entries...)
		}},
		{name: "entry size", data: tarOf(tfile("a", strings.Repeat("a", 2<<20))), lim: bigInput,
			want: "limit:" + LimitEntrySize},
		{name: "total size", data: tarOf(tfile("a", large), tfile("b", large), tfile("c", large)), lim: bigInput,
			want: "limit:" + LimitTotalSize},
		{name: "input size", data: tarOf(tfile("a", "x")), lim: func(l *Limits) { l.MaxInputSize = 600 },
			want: "limit:" + LimitInputSize},
		{name: "dot dot", data: tarOf(tfile("../evil", "x")), want: "rule:" + RuleNameDotDot},
		{name: "absolute", data: tarOf(tfile("/etc/passwd", "x")), want: "rule:" + RuleNameAbsolute},
		{name: "drive letter", data: tarOf(tfile("C:x", "x")), want: "rule:" + RuleNameDrive},
		{name: "backslash", data: tarOf(tfile(`a\b`, "x")), want: "rule:" + RuleNameBackslash},
		{name: "control", data: tarOf(tfile("a\nb", "x")), want: "rule:" + RuleNameControl},
		{name: "dot prefix", data: tarOf(tfile("./a", "x")), want: "rule:" + RuleNameNotClean},
		{name: "duplicate", data: tarOf(tfile("a", "1"), tfile("a", "2")), want: "rule:" + RuleDuplicate},
		{name: "duplicate in case", data: tarOf(tfile("Makefile", "1"), tfile("makefile", "2")),
			want: "rule:" + RuleDuplicate},
		{name: "symlink", data: tarOf(typed(tfile("link", ""), tar.TypeSymlink, "/etc/passwd")),
			want: "rule:" + RuleNonRegular},
		{name: "hard link", data: tarOf(tfile("a", "x"), typed(tfile("b", ""), tar.TypeLink, "a")),
			want: "rule:" + RuleNonRegular},
		{name: "device", data: tarOf(typed(tfile("dev", ""), tar.TypeChar, "")), want: "rule:" + RuleNonRegular},
		{name: "fifo", data: tarOf(typed(tfile("fifo", ""), tar.TypeFifo, "")), want: "rule:" + RuleNonRegular},
		{name: "global header", want: "rule:" + RuleNonRegular, data: tarOf(tarEntry{hdr: tar.Header{
			Name: "global", Typeflag: tar.TypeXGlobalHeader, PAXRecords: map[string]string{"comment": "x"}}})},
		{name: "old GNU sparse", data: tarRaw(gnuSparseHeader()), want: "rule:" + RuleSparse},
		{name: "PAX sparse", data: tarRaw(paxSparse()), want: "rule:" + RuleSparse},
		{name: "directory with content", data: tarRaw(rawTarHeader("d/", tar.TypeDir, 5)), want: "rule:" + RuleDirContent},
		{name: "truncated in an entry", data: cutTar(func(b []byte) []byte { return b[:600] }), want: "rule:" + RuleFormat},
		{name: "truncated at an entry", data: cutTar(func(b []byte) []byte { return b[:len(b)-tarEndSize] }),
			want: "rule:" + RuleFormat},
		{name: "cut after a file of zeros", want: "rule:" + RuleFormat, data: func(tb testing.TB) []byte {
			var buf bytes.Buffer
			w := tar.NewWriter(&buf)
			if err := w.WriteHeader(&tar.Header{Name: "a", Mode: 0o644, Size: 1024, Typeflag: tar.TypeReg}); err != nil {
				tb.Fatal(err)
			}
			if _, err := w.Write(make([]byte, 1024)); err != nil {
				tb.Fatal(err)
			}
			// Flush without Close writes no end-of-archive marker.
			if err := w.Flush(); err != nil {
				tb.Fatal(err)
			}
			return buf.Bytes()
		}},
		{name: "file of zeros and the end marker", data: tarOf(tfile("a", strings.Repeat("\x00", 1024))),
			seen: []string{"a=" + strings.Repeat("\x00", 1024)}},
		{name: "one end block", data: cutTar(func(b []byte) []byte { return b[:len(b)-512] }), want: "rule:" + RuleFormat},
		{name: "data after the end", data: cutTar(func(b []byte) []byte { return append(b, "hidden"...) }),
			want: "rule:" + RuleFormat},
		{name: "bad header checksum", data: cutTar(func(b []byte) []byte { b[0] = 'b'; return b }), want: "rule:" + RuleFormat},
		{name: "empty input", data: func(testing.TB) []byte { return nil }, want: "rule:" + RuleFormat},
		{name: "not a tar", data: func(testing.TB) []byte { return []byte("hello") }, want: "rule:" + RuleFormat},
	}
}

func TestWalkTar(t *testing.T) {
	for _, tt := range tarCases() {
		t.Run(tt.name, func(t *testing.T) {
			lim := testLimits()
			if tt.lim != nil {
				tt.lim(&lim)
			}
			var seen []string
			err := WalkTar(context.Background(), bytes.NewReader(tt.data(t)), lim, readAll(&seen))
			if got := kind(err); got != tt.want {
				t.Fatalf("WalkTar error = %v (%s), want %s", err, got, tt.want)
			}
			if tt.want == "" && !slices.Equal(seen, tt.seen) {
				t.Errorf("WalkTar saw %q, want %q", seen, tt.seen)
			}
		})
	}
}

func TestWalkTarStops(t *testing.T) {
	data := buildTar(t, tfile("a", "hello"), tfile("b", "world"))
	boom := errors.New("boom")
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	tests := []struct {
		name  string
		clock bool
		ctx   context.Context
		lim   Limits
		r     io.Reader
		fn    WalkFunc
		want  error
		kind  string
	}{
		{name: "callback error", ctx: context.Background(), lim: testLimits(), r: bytes.NewReader(data),
			fn: func(Entry, io.Reader) error { return boom }, want: boom, kind: "other"},
		{name: "canceled", ctx: canceled, lim: testLimits(), r: bytes.NewReader(data), want: context.Canceled,
			kind: "other"},
		{name: "time", clock: true, ctx: context.Background(), lim: testLimits(),
			r: bytes.NewReader(data), kind: "limit:" + LimitTime},
		{name: "input error", ctx: context.Background(), lim: testLimits(), r: failingReader{boom}, want: boom,
			kind: "other"},
		{name: "invalid limits", ctx: context.Background(), lim: Limits{MaxEntries: 1}, r: bytes.NewReader(data),
			kind: "other"},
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
			err := WalkTar(tt.ctx, tt.r, tt.lim, fn)
			if got := kind(err); got != tt.kind {
				t.Fatalf("WalkTar error = %v (%s), want %s", err, got, tt.kind)
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Errorf("WalkTar error = %v, want it to wrap %v", err, tt.want)
			}
		})
	}
}
