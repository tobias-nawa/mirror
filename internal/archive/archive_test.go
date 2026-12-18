// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package archive

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"strings"
	"testing"
	"time"
)

func TestDefaultLimits(t *testing.T) {
	lim := DefaultLimits()
	if err := lim.validate(); err != nil {
		t.Fatalf("DefaultLimits are invalid: %v", err)
	}
	// The sizes of a Go module zip (https://go.dev/ref/mod#zip-files).
	if lim.MaxInputSize != 500<<20 || lim.MaxTotalSize != 500<<20 {
		t.Errorf("DefaultLimits sizes = %d and %d, want 500 MiB", lim.MaxInputSize, lim.MaxTotalSize)
	}
}

func TestLimitsValidate(t *testing.T) {
	tests := []struct {
		name string
		edit func(l *Limits)
		want string
	}{
		{"entries", func(l *Limits) { l.MaxEntries = 0 }, LimitEntries},
		{"entry size", func(l *Limits) { l.MaxEntrySize = -1 }, LimitEntrySize},
		{"total size", func(l *Limits) { l.MaxTotalSize = 0 }, LimitTotalSize},
		{"input size", func(l *Limits) { l.MaxInputSize = 0 }, LimitInputSize},
		{"time", func(l *Limits) { l.MaxDuration = 0 }, LimitTime},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lim := testLimits()
			tt.edit(&lim)
			err := lim.validate()
			if err == nil || !strings.Contains(err.Error(), "limit "+tt.want+" ") {
				t.Errorf("validate() = %v, want an error that names %s", err, tt.want)
			}
		})
	}
}

func TestErrorMessages(t *testing.T) {
	cause := errors.New("zip: checksum error")
	tests := []struct {
		err  error
		want string
	}{
		{&LimitError{Limit: LimitEntries, Max: 8}, "archive: over the limit entries of 8 entries"},
		{&LimitError{Limit: LimitTime, Max: int64(time.Minute)}, "archive: over the limit time of 1m0s"},
		{&LimitError{Limit: LimitInputSize, Max: 16}, "archive: over the limit input-size of 16 bytes"},
		{&LimitError{Limit: LimitEntrySize, Max: 16, Name: "a\nb"},
			`archive: entry "a\nb" is over the limit entry-size of 16 bytes`},
		{&RuleError{Rule: RuleFormat}, "archive: rule format"},
		{&RuleError{Rule: RuleFormat, Err: cause}, "archive: rule format: zip: checksum error"},
		{&RuleError{Rule: RuleNameControl, Name: "a\x00\x1b[31m"},
			`archive: entry "a\x00\x1b[31m" breaks the rule name-control`},
		{&RuleError{Rule: RuleFormat, Name: "a", Err: cause}, `archive: entry "a" breaks the rule format: zip: checksum error`},
	}
	for _, tt := range tests {
		if got := tt.err.Error(); got != tt.want {
			t.Errorf("Error() = %q, want %q", got, tt.want)
		}
	}
	if !errors.Is(&RuleError{Rule: RuleFormat, Err: cause}, cause) {
		t.Error("RuleError does not unwrap to its cause")
	}
}

// lyingReader returns more bytes than any header could declare, as a broken decompressor would.
type lyingReader struct{ err error }

func (l lyingReader) Read(p []byte) (int, error) {
	if l.err != nil {
		return 0, l.err
	}
	return len(p), nil
}

// TestEntryReader checks the limits on the bytes that a reader returns, which the archive readers of the standard
// library keep equal to the declared size.
func TestEntryReader(t *testing.T) {
	boom := errors.New("boom")
	tests := []struct {
		name string
		r    io.Reader
		max  int64
		want string
	}{
		{"entry size", lyingReader{}, 100, "limit:" + LimitEntrySize},
		{"total size", lyingReader{}, 10 << 20, "limit:" + LimitTotalSize},
		{"read error", lyingReader{err: boom}, 100, "rule:" + RuleFormat},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := newMeter(context.Background(), testLimits())
			if err != nil {
				t.Fatal(err)
			}
			_, err = io.Copy(io.Discard, &entryReader{m: m, r: tt.r, name: "a", max: tt.max})
			if got := kind(err); got != tt.want {
				t.Errorf("entryReader error = %v (%s), want %s", err, got, tt.want)
			}
		})
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m, err := newMeter(ctx, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&entryReader{m: m, r: lyingReader{}, max: 100}).Read(make([]byte, 10)); !errors.Is(err, context.Canceled) {
		t.Errorf("entryReader error = %v after cancel, want context.Canceled", err)
	}
}

// TestStopBetweenEntries cancels the context in the callback; the walk stops before the next entry.
func TestStopBetweenEntries(t *testing.T) {
	// Directories have no content to read, so only the check between entries can stop the walk.
	zipData := buildZip(t, zdir("a/"), zdir("b/"))
	tarData := buildTar(t, tdir("a/"), tdir("b/"))
	walks := map[string]func(ctx context.Context, fn WalkFunc) error{
		"zip": func(ctx context.Context, fn WalkFunc) error {
			return WalkZip(ctx, bytes.NewReader(zipData), int64(len(zipData)), testLimits(), fn)
		},
		"tar": func(ctx context.Context, fn WalkFunc) error {
			return WalkTar(ctx, bytes.NewReader(tarData), testLimits(), fn)
		},
	}
	for name, walk := range walks {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			err := walk(ctx, func(_ Entry, content io.Reader) error {
				calls++
				_, err := io.ReadAll(content)
				cancel()
				return err
			})
			if !errors.Is(err, context.Canceled) || calls != 1 {
				t.Errorf("walk error = %v after %d calls, want context.Canceled after 1", err, calls)
			}
		})
	}
}

// TestLargestLimits reads with limits of math.MaxInt64, which must not overflow the room left under a limit.
func TestLargestLimits(t *testing.T) {
	lim := testLimits()
	lim.MaxEntrySize = math.MaxInt64
	lim.MaxTotalSize = math.MaxInt64
	lim.MaxInputSize = math.MaxInt64
	out, err := gunzip(context.Background(), bytes.NewReader(gzipBytes(t, []byte("hi"))), lim)
	if err != nil || string(out) != "hi" {
		t.Fatalf("gzip = %q, %v, want hi", out, err)
	}
	data := buildTar(t, tfile("a", "hi"))
	if err := WalkTar(context.Background(), bytes.NewReader(data), lim, readAll(new([]string))); err != nil {
		t.Fatalf("WalkTar error = %v", err)
	}
}
