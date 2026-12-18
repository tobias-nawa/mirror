// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package gomod

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

func render(t *testing.T, path string, md ecosystem.Metadata, hidden map[string]bool) (string, error) {
	t.Helper()
	a := New(Options{})
	req, err := a.Parse("GET", path, "")
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	err = a.Render(&b, req, md, hidden, "https://mirror.example.org:6477/go/golang")
	return b.String(), err
}

func versions(vs ...string) ecosystem.Metadata {
	var md ecosystem.Metadata
	pub := time.Date(2026, 12, 15, 17, 53, 12, 0, time.UTC)
	for _, v := range vs {
		md.Versions = append(md.Versions, ecosystem.Version{Package: "example.com/m", Version: v, Published: pub})
	}
	return md
}

func TestRenderList(t *testing.T) {
	tests := []struct {
		name   string
		md     ecosystem.Metadata
		hidden map[string]bool
		want   string
	}{
		{"all visible", versions("v1.1.0", "v1.0.0"), nil, "v1.1.0\nv1.0.0\n"},
		{"one hidden", versions("v1.1.0", "v1.0.0", "v1.2.0-pre"), map[string]bool{"v1.1.0": true},
			"v1.0.0\nv1.2.0-pre\n"},
		{"empty upstream list", ecosystem.Metadata{}, nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := render(t, "example.com/m/@v/list", tt.md, tt.hidden)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("Render = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRenderListAllHidden(t *testing.T) {
	out, err := render(t, "example.com/m/@v/list", versions("v1.0.0", "v1.1.0"),
		map[string]bool{"v1.0.0": true, "v1.1.0": true})
	if !errors.Is(err, ecosystem.ErrHidden) || out != "" {
		t.Fatalf("Render = %q, %v; want nothing and ErrHidden, so the client sees the block", out, err)
	}
}

func TestRenderListRefusesBadVersion(t *testing.T) {
	if _, err := render(t, "example.com/m/@v/list", versions("v1.0.0\nv9.9.9"), nil); err == nil {
		t.Fatal("Render wrote a version with a line feed")
	}
}

func TestRenderLatest(t *testing.T) {
	const pseudo = "v0.0.0-20191109021931-daa7c04131f5"
	tests := []struct {
		name   string
		md     ecosystem.Metadata
		hidden map[string]bool
		want   string
	}{
		{"highest release", versions("v1.0.0", "v1.10.0", "v1.9.0", "v2.0.0-pre"), nil, "v1.10.0"},
		{"release over newer pre-release", versions("v1.2.2", "v1.2.3-pre"), nil, "v1.2.2"},
		{"newest hidden", versions("v1.0.0", "v1.1.0"), map[string]bool{"v1.1.0": true}, "v1.0.0"},
		{"pre-release when no release is visible", versions("v1.0.0", "v1.1.0-rc.1", "v1.1.0-rc.2"),
			map[string]bool{"v1.0.0": true}, "v1.1.0-rc.2"},
		{"pre-release over pseudo-version", versions(pseudo, "v0.1.0-alpha"), nil, "v0.1.0-alpha"},
		{"pseudo-version", versions(pseudo), nil, pseudo},
		{"compatible over incompatible", versions("v1.5.0", "v2.0.0+incompatible"), nil, "v1.5.0"},
		{"compatible pre-release over incompatible release", versions("v1.6.0-rc.1", "v3.0.0+incompatible"), nil,
			"v1.6.0-rc.1"},
		{"compatible pseudo-version over incompatible release", versions(pseudo, "v3.0.0+incompatible"), nil,
			pseudo},
		{"incompatible when no compatible is visible", versions("v1.5.0", "v2.0.0+incompatible",
			"v3.0.0+incompatible"), map[string]bool{"v1.5.0": true}, "v3.0.0+incompatible"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := render(t, "example.com/m/@latest", tt.md, tt.hidden)
			if err != nil {
				t.Fatal(err)
			}
			want := `{"Version":"` + tt.want + `","Time":"2026-12-15T17:53:12Z"}`
			if got != want {
				t.Fatalf("Render = %s, want %s", got, want)
			}
		})
	}
}

func TestRenderLatestWithoutTime(t *testing.T) {
	md := ecosystem.Metadata{Versions: []ecosystem.Version{{Package: "example.com/m", Version: "v1.0.0"}}}
	got, err := render(t, "example.com/m/@latest", md, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != `{"Version":"v1.0.0"}` {
		t.Fatalf("Render = %s", got)
	}
}

func TestRenderLatestNoneVisible(t *testing.T) {
	_, err := render(t, "example.com/m/@latest", versions("v1.0.0"), map[string]bool{"v1.0.0": true})
	if !errors.Is(err, ecosystem.ErrHidden) {
		t.Fatalf("error = %v, want ErrHidden: a block must not become 404", err)
	}
	_, err = render(t, "example.com/m/@latest", ecosystem.Metadata{}, nil)
	wantCode(t, err, ecosystem.CodeNotFound)
	_, err = render(t, "example.com/m/@latest", versions("v1", "garbage"), nil)
	if !errors.Is(err, ecosystem.ErrHidden) {
		t.Fatalf("error = %v, want ErrHidden for versions that do not parse", err)
	}
}

func TestRenderInfo(t *testing.T) {
	raw := infoDoc("v1.0.0", t1)
	md := versions("v1.0.0")
	md.Raw = []byte(raw)
	got, err := render(t, "example.com/m/@v/v1.0.0.info", md, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != raw {
		t.Fatalf("Render = %s, want the upstream .info unchanged", got)
	}
	if _, err := render(t, "example.com/m/@v/v1.0.0.info", md, map[string]bool{"v1.0.0": true}); !errors.Is(err,
		ecosystem.ErrHidden) {
		t.Fatalf("hidden .info: error = %v, want ErrHidden", err)
	}
	if _, err := render(t, "example.com/m/@v/v1.0.1.info", md, nil); err == nil {
		t.Fatal("Render wrote the .info of another version")
	}
}

func TestRenderFiles(t *testing.T) {
	for _, p := range []string{"example.com/m/@v/v1.0.0.mod", "example.com/m/@v/v1.0.0.zip"} {
		if _, err := render(t, p, versions("v1.0.0"), nil); err == nil {
			t.Errorf("Render(%s) did not refuse a file", p)
		}
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errBroken }

func TestRenderWriteError(t *testing.T) {
	a := New(Options{})
	md := versions("v1.0.0")
	md.Raw = []byte(infoDoc("v1.0.0", t1))
	for _, p := range []string{"example.com/m/@v/list", "example.com/m/@latest", "example.com/m/@v/v1.0.0.info"} {
		req, err := a.Parse("GET", p, "")
		if err != nil {
			t.Fatal(err)
		}
		if err := a.Render(failWriter{}, req, md, nil, ""); !errors.Is(err, errBroken) {
			t.Errorf("Render(%s) error = %v, want the write error", p, err)
		}
	}
}
