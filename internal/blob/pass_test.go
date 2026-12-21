// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"errors"
	"io"
	"strings"
	"testing"
)

// filledTemp returns a temp file filled with content.
func filledTemp(t *testing.T, s *Store, content string) (*Temp, Digest) {
	t.Helper()
	tmp, err := s.CreateTemp()
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := tmp.Fill(strings.NewReader(content), 100)
	if err != nil {
		t.Fatal(err)
	}
	return tmp, d
}

// TestPass: every File of a passing temp file reads the content; the temp file goes with the last Close, and
// nothing is stored under blobs/.
func TestPass(t *testing.T) {
	s, dir := newStore(t)
	tmp, d := filledTemp(t, s, "passing")
	p, err := tmp.Pass(d)
	if err != nil {
		t.Fatal(err)
	}
	a, err := p.Open()
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.Open()
	if err != nil {
		t.Fatal(err)
	}
	p.Close()
	p.Close()
	wantPassing(t, d, a, b)
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if len(tmpEntries(t, dir)) != 1 {
		t.Error("the temp file went while a File was open")
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if n := len(tmpEntries(t, dir)); n != 0 {
		t.Errorf("%d temp files left", n)
	}
	if _, err := p.Open(); err == nil {
		t.Error("Open after the last Close passed")
	}
	if _, err := s.Open(t.Context(), d); err == nil {
		t.Error("a passing file was stored")
	}
}

// TestPassRefuses: an unverified digest removes the temp file; a temp file out of order is refused.
func TestPassRefuses(t *testing.T) {
	s, dir := newStore(t)
	tmp, _ := filledTemp(t, s, "content")
	if _, err := tmp.Pass(sum([]byte("other"))); !errors.Is(err, ErrDigest) {
		t.Errorf("Pass(other): %v", err)
	}
	if n := len(tmpEntries(t, dir)); n != 0 {
		t.Errorf("%d temp files left", n)
	}
	if _, err := tmp.Pass(sum([]byte("content"))); !errors.Is(err, ErrTempState) {
		t.Errorf("Pass after Discard: %v", err)
	}
}

// TestPassOwnsTheFile: a Discard of the Temp after Pass leaves the content readable.
func TestPassOwnsTheFile(t *testing.T) {
	s, dir := newStore(t)
	tmp, d := filledTemp(t, s, "owned")
	p, err := tmp.Pass(d)
	if err != nil {
		t.Fatal(err)
	}
	if err := tmp.Discard(); err != nil {
		t.Fatal(err)
	}
	f, err := p.Open()
	if err != nil {
		t.Fatal(err)
	}
	p.Close()
	if got, err := io.ReadAll(f); err != nil || string(got) != "owned" {
		t.Errorf("content %q, %v", got, err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if n := len(tmpEntries(t, dir)); n != 0 {
		t.Errorf("%d temp files left", n)
	}
}

// wantPassing checks that each file reads the content "passing" of d.
func wantPassing(t *testing.T, d Digest, files ...*File) {
	t.Helper()
	for _, f := range files {
		got, err := io.ReadAll(f)
		if err != nil || string(got) != "passing" || !f.Passing() || f.Digest() != d || f.Size() != 7 {
			t.Errorf("content %q, %v", got, err)
		}
	}
}
