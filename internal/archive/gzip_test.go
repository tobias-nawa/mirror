// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package archive

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

// gunzip reads all of data through NewGzipReader.
func gunzip(ctx context.Context, data io.Reader, lim Limits) ([]byte, error) {
	r, err := NewGzipReader(ctx, data, lim)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func gzipCases(tb testing.TB) []struct {
	name string
	data []byte
	lim  func(l *Limits)
	want string
	out  string
} {
	zeros := make([]byte, 4<<20)
	large := bytes.Repeat([]byte("a"), 900<<10)
	hello := gzipBytes(tb, []byte("hello"))
	flip := func(b []byte, i int) []byte {
		b = slices.Clone(b)
		b[len(b)+i] ^= 0xff
		return b
	}
	return []struct {
		name string
		data []byte
		lim  func(l *Limits)
		want string
		out  string
	}{
		{name: "one member", data: hello, out: "hello"},
		{name: "two members", data: gzipBytes(tb, []byte("hello"), []byte(" world")), out: "hello world"},
		{name: "empty member", data: gzipBytes(tb, nil)},
		{name: "bomb", data: gzipBytes(tb, zeros), want: "limit:" + LimitTotalSize},
		{name: "members add up", data: gzipBytes(tb, large, large, large), want: "limit:" + LimitTotalSize},
		{name: "input size", data: hello, lim: func(l *Limits) { l.MaxInputSize = 10 }, want: "limit:" + LimitInputSize},
		{name: "truncated", data: hello[:len(hello)-3], want: "rule:" + RuleFormat},
		{name: "wrong checksum", data: flip(hello, -8), want: "rule:" + RuleFormat},
		{name: "wrong size", data: flip(hello, -1), want: "rule:" + RuleFormat},
		{name: "data after a member", data: append(slices.Clone(hello), "hidden"...), want: "rule:" + RuleFormat},
		{name: "not gzip", data: []byte("hello"), want: "rule:" + RuleFormat},
		{name: "empty input", data: nil, want: "rule:" + RuleFormat},
	}
}

func TestNewGzipReader(t *testing.T) {
	for _, tt := range gzipCases(t) {
		t.Run(tt.name, func(t *testing.T) {
			lim := testLimits()
			if tt.lim != nil {
				tt.lim(&lim)
			}
			out, err := gunzip(context.Background(), bytes.NewReader(tt.data), lim)
			if got := kind(err); got != tt.want {
				t.Fatalf("gzip error = %v (%s), want %s", err, got, tt.want)
			}
			if tt.want == "" && string(out) != tt.out {
				t.Errorf("gzip read %q, want %q", out, tt.out)
			}
		})
	}
}

func TestNewGzipReaderStops(t *testing.T) {
	data := gzipBytes(t, []byte(strings.Repeat("hello", 1000)))
	boom := errors.New("boom")
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	tests := []struct {
		name  string
		clock bool
		ctx   context.Context
		lim   Limits
		r     io.Reader
		want  error
		kind  string
	}{
		{name: "canceled", ctx: canceled, lim: testLimits(), r: bytes.NewReader(data), want: context.Canceled, kind: "other"},
		{name: "time", clock: true, ctx: context.Background(), lim: testLimits(),
			r: bytes.NewReader(data), kind: "limit:" + LimitTime},
		{name: "input error", ctx: context.Background(), lim: testLimits(), r: failingReader{boom}, want: boom, kind: "other"},
		{name: "invalid limits", ctx: context.Background(), lim: Limits{}, r: bytes.NewReader(data), kind: "other"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.clock {
				stepClock(t)
			}
			_, err := gunzip(tt.ctx, tt.r, tt.lim)
			if got := kind(err); got != tt.kind {
				t.Fatalf("gzip error = %v (%s), want %s", err, got, tt.kind)
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Errorf("gzip error = %v, want it to wrap %v", err, tt.want)
			}
		})
	}
}

// TestTarGzip reads a tar inside gzip, the form of npm and crate packages.
func TestTarGzip(t *testing.T) {
	zeros := strings.Repeat("\x00", 900<<10)
	tests := []struct {
		name string
		data []byte
		want string
		seen []string
	}{
		{name: "package", data: gzipBytes(t, buildTar(t, tfile("package/a.js", "x"))), seen: []string{"package/a.js=x"}},
		{name: "bomb", data: gzipBytes(t, buildTar(t, tfile("a", zeros), tfile("b", zeros), tfile("c", zeros))),
			want: "limit:" + LimitTotalSize},
		{name: "cut gzip trailer", want: "rule:" + RuleFormat, data: func() []byte {
			b := gzipBytes(t, buildTar(t, tfile("a", "x")))
			return b[:len(b)-4]
		}()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lim := testLimits()
			// MaxInputSize holds on the tar stream too, which is the decompressed gzip stream.
			lim.MaxInputSize = 8 << 20
			var seen []string
			gz, err := NewGzipReader(context.Background(), bytes.NewReader(tt.data), lim)
			if err == nil {
				err = WalkTar(context.Background(), gz, lim, readAll(&seen))
			}
			if got := kind(err); got != tt.want {
				t.Fatalf("tar.gz error = %v (%s), want %s", err, got, tt.want)
			}
			if tt.want == "" && !slices.Equal(seen, tt.seen) {
				t.Errorf("tar.gz saw %q, want %q", seen, tt.seen)
			}
		})
	}
}
