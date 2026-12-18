// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package cargo

import (
	"bytes"
	"errors"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

func render(t *testing.T, a *Adapter, path string, md ecosystem.Metadata, hidden map[string]bool) (string, error) {
	t.Helper()
	req, err := a.Parse("GET", path, "")
	if err != nil {
		t.Fatalf("Parse(%q): %v", path, err)
	}
	var b bytes.Buffer
	err = a.Render(&b, req, md, hidden, mirrorBase)
	if err != nil && b.Len() != 0 {
		t.Fatalf("Render wrote %d bytes and returned %v", b.Len(), err)
	}
	return b.String(), err
}

func TestRenderIndex(t *testing.T) {
	a := newAdapter(t)
	raw := "\n" + itoa048 + "\r\nnot json\n" + mk("name", `"evil"`, "vers", `"9.0.0"`, "cksum", zeroSum) + "\n" +
		mk("name", `"itoa"`, "vers", `"2.0.0"`, "cksum", zeroSum, "v", `3`) + "\n" + itoa100 + "\n" + itoa1019
	md := ecosystem.Metadata{Raw: []byte(raw), Versions: itoaVersions()}
	tests := []struct {
		what   string
		hidden map[string]bool
		want   string
	}{
		{"nothing hidden", nil, itoa048 + "\r\n" + itoa100 + "\n" + itoa1019 + "\n"},
		{"a version hidden", map[string]bool{"1.0.19": true}, itoa048 + "\r\n" + itoa100 + "\n"},
		{"a file hidden", map[string]bool{"crates/itoa/0.4.8/download": true}, itoa100 + "\n" + itoa1019 + "\n"},
		{"a version not in the metadata", map[string]bool{"2.0.0": true}, itoa048 + "\r\n" + itoa100 + "\n" +
			itoa1019 + "\n"},
	}
	for _, tt := range tests {
		got, err := render(t, a, "it/oa/itoa", md, tt.hidden)
		if err != nil || got != tt.want {
			t.Errorf("%s: Render = %q, %v\nwant %q", tt.what, got, err, tt.want)
		}
	}
	hideAll := map[string]bool{"0.4.8": true, "1.0.0": true, "1.0.19": true}
	if got, err := render(t, a, "it/oa/itoa", md, hideAll); !errors.Is(err, ecosystem.ErrHidden) {
		t.Errorf("Render with every version hidden = %q, %v", got, err)
	}
}

// TestRenderIndexListsOnlyDecidedLines checks that a line is listed only when the metadata the core decided on
// names its version with the same file and hash.
func TestRenderIndexListsOnlyDecidedLines(t *testing.T) {
	a := newAdapter(t)
	tests := map[string]func([]ecosystem.Version){
		"no hash":         func(vs []ecosystem.Version) { vs[0].Files[0].Hashes = nil },
		"other hash":      func(vs []ecosystem.Version) { vs[0].Files[0].Hashes[0].Value = sum100 },
		"other algorithm": func(vs []ecosystem.Version) { vs[0].Files[0].Hashes[0].Algorithm = "sha512" },
		"other path":      func(vs []ecosystem.Version) { vs[0].Files[0].Path = "crates/Itoa/0.4.8/download" },
		"other package":   func(vs []ecosystem.Version) { vs[0].Package = "serde" },
		"two files":       func(vs []ecosystem.Version) { vs[0].Files = append(vs[0].Files, vs[0].Files[0]) },
	}
	for what, change := range tests {
		vs := itoaVersions()
		change(vs)
		got, err := render(t, a, "it/oa/itoa", ecosystem.Metadata{Raw: []byte(itoaIndex), Versions: vs}, nil)
		if err != nil || got != itoa100+"\n"+itoa1019+"\n" {
			t.Errorf("%s: Render = %q, %v", what, got, err)
		}
	}
	md := ecosystem.Metadata{Raw: []byte(itoaIndex), Versions: nil}
	if _, err := render(t, a, "it/oa/itoa", md, nil); !errors.Is(err, ecosystem.ErrHidden) {
		t.Errorf("Render without versions: %v", err)
	}
}

func TestRenderConfigAnswer(t *testing.T) {
	got, err := render(t, newAdapter(t), "config.json", ecosystem.Metadata{}, nil)
	want := `{"dl":"` + mirrorBase + `/crates/{crate}/{version}/download","auth-required":true}` + "\n"
	if err != nil || got != want {
		t.Errorf("Render(config.json) = %q, %v", got, err)
	}
}

// TestRenderConfigAnonymous checks that a mirror that serves pulls without a token does not make cargo demand one.
func TestRenderConfigAnonymous(t *testing.T) {
	a := newAdapter(t)
	req, err := a.Parse("GET", "config.json", "")
	if err != nil || req.AnonymousPull {
		t.Fatalf("Parse = %+v, %v", req, err)
	}
	req.AnonymousPull = true
	var b bytes.Buffer
	if err := a.Render(&b, req, ecosystem.Metadata{}, nil, mirrorBase); err != nil {
		t.Fatal(err)
	}
	want := `{"dl":"` + mirrorBase + `/crates/{crate}/{version}/download","auth-required":false}` + "\n"
	if b.String() != want {
		t.Errorf("Render(config.json) = %q, want %q", b.String(), want)
	}
}

func TestRenderErrors(t *testing.T) {
	a := newAdapter(t)
	var b bytes.Buffer
	file := ecosystem.Request{Kind: ecosystem.KindFile, Package: "itoa", Version: "1.0.0",
		Path: "crates/itoa/1.0.0/download"}
	if err := a.Render(&b, file, ecosystem.Metadata{}, nil, mirrorBase); err == nil {
		t.Error("Render answered a download")
	}
	foreign := ecosystem.Request{Kind: ecosystem.KindMetadata, Package: "serde", Path: "it/oa/itoa"}
	if err := a.Render(&b, foreign, ecosystem.Metadata{}, nil, mirrorBase); err == nil {
		t.Error("Render accepted a request whose package does not match its path")
	}
	cfg := ecosystem.Request{Kind: ecosystem.KindMetadata, Path: "config.json", Form: MediaJSON}
	if err := a.Render(&b, cfg, ecosystem.Metadata{}, nil, "ftp://x"); err == nil {
		t.Error("Render accepted a base that is no http URL")
	}
	idx := ecosystem.Request{Kind: ecosystem.KindMetadata, Package: "foo", Path: "3/f/foo", Form: MediaIndex}
	dup := []byte(mk("name", `"foo"`, "vers", `"1.0.0"`) + "\n" + mk("name", `"foo"`, "vers", `"1.0.0"`))
	if err := a.Render(&b, idx, ecosystem.Metadata{Raw: dup}, nil, mirrorBase); err == nil {
		t.Error("Render accepted an index file with one version twice")
	}
	if b.Len() != 0 {
		t.Errorf("Render wrote %q on errors", b.String())
	}
	if err := a.Render(failWriter{}, cfg, ecosystem.Metadata{}, nil, mirrorBase); err == nil {
		t.Error("Render hid the error of the writer")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }
