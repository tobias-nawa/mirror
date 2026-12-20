// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package archive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"testing"
	"time"
)

func fuzzLimits() Limits {
	return Limits{
		MaxEntries:   64,
		MaxEntrySize: 1 << 20,
		MaxTotalSize: 2 << 20,
		MaxInputSize: 1 << 20,
		MaxDuration:  10 * time.Second,
	}
}

// checkingWalk reads every entry and fails on an entry that should not have reached the callback.
func checkingWalk(lim Limits) WalkFunc {
	entries := 0
	var total int64
	return func(e Entry, content io.Reader) error {
		entries++
		if rule := checkName(e.Name, e.Dir); rule != "" {
			return fmt.Errorf("entry %q breaks %s and reached the callback", e.Name, rule)
		}
		if entries > lim.MaxEntries {
			return fmt.Errorf("entry %d is over the entry limit", entries)
		}
		b, err := io.ReadAll(content)
		total += int64(len(b))
		if int64(len(b)) > lim.MaxEntrySize || total > lim.MaxTotalSize {
			return fmt.Errorf("entry %q: read %d bytes, %d in total, over the limits", e.Name, len(b), total)
		}
		if err == nil && int64(len(b)) != e.Size {
			return fmt.Errorf("entry %q: read %d bytes, the header declares %d", e.Name, len(b), e.Size)
		}
		return err
	}
}

// typedOnly fails unless err is nil, a *LimitError, or a *RuleError: the fuzz input is the only source of errors.
func typedOnly(t *testing.T, err error) {
	if kind(err) == "other" {
		t.Fatalf("untyped error: %v", err)
	}
}

// addSeed skips the large seeds of the limit tests: the fuzzer mutates a small input faster, and the limits are
// reached from small inputs too.
func addSeed(f *testing.F, data []byte) {
	if len(data) <= 64<<10 {
		f.Add(data)
	}
}

func FuzzWalkZip(f *testing.F) {
	for _, c := range zipCases() {
		addSeed(f, c.data(f))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		lim := fuzzLimits()
		err := WalkZip(context.Background(), bytes.NewReader(data), int64(len(data)), lim, checkingWalk(lim))
		typedOnly(t, err)
	})
}

func FuzzWalkTar(f *testing.F) {
	for _, c := range tarCases() {
		addSeed(f, c.data(f))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		lim := fuzzLimits()
		typedOnly(t, WalkTar(context.Background(), bytes.NewReader(data), lim, checkingWalk(lim)))
	})
}

func FuzzGzipReader(f *testing.F) {
	for _, c := range gzipCases(f) {
		addSeed(f, c.data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		lim := fuzzLimits()
		out, err := gunzip(context.Background(), bytes.NewReader(data), lim)
		typedOnly(t, err)
		if int64(len(out)) > lim.MaxTotalSize {
			t.Fatalf("read %d bytes, over the limit %d", len(out), lim.MaxTotalSize)
		}
	})
}

func FuzzGoZipHash(f *testing.F) {
	for _, m := range goModules() {
		addSeed(f, readGoTestdata(f, m.file+".zip"))
	}
	const p = "example.com/m@v1.0.0/"
	addSeed(f, buildZip(f, zdir(p), zfile(p+"go.mod", "module example.com/m\n"), zfile(p+"sub/a.go", "package sub\n")))
	addSeed(f, buildZip(f, zfile(p+"a.go", "1"), zfile("example.com/n@v1.0.0/a.go", "2")))
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := goZipHash(data, "example.com/m", "v1.0.0", fuzzLimits())
		typedOnly(t, err)
		if err != nil {
			return
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(got)
		if err != nil || len(raw) != sha256.Size {
			t.Fatalf("hash %q is not a base64 SHA-256", got)
		}
	})
}
