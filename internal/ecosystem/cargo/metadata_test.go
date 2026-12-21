// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package cargo

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

func metadata(t *testing.T, a *Adapter, f ecosystem.Fetcher, path string) (ecosystem.Metadata, error) {
	t.Helper()
	req, err := a.Parse("GET", path, "")
	if err != nil {
		t.Fatalf("Parse(%q): %v", path, err)
	}
	return a.Metadata(t.Context(), f, req)
}

// itoaVersions are the versions of itoaIndex.
func itoaVersions() []ecosystem.Version {
	v := func(vers, sum string, published time.Time) ecosystem.Version {
		return ecosystem.Version{Package: "itoa", Version: vers, Published: published, Files: []ecosystem.File{{
			Path:   "crates/itoa/" + vers + "/download",
			Source: staticURL + vers + "/download",
			Hashes: []ecosystem.Hash{{Algorithm: HashSHA256, Value: sum}},
		}}}
	}
	return []ecosystem.Version{
		v("0.4.8", sum048, time.Date(2021, 8, 22, 5, 23, 32, 0, time.UTC)),
		v("1.0.0", sum100, time.Date(2021, 12, 12, 18, 42, 10, 0, time.UTC)),
		v("1.0.19", sum1019, time.Date(2026, 11, 9, 1, 42, 29, 0, time.UTC)),
	}
}

func versionsEqual(a, b []ecosystem.Version) bool {
	return slices.EqualFunc(a, b, func(x, y ecosystem.Version) bool {
		return x.Package == y.Package && x.Version == y.Version && x.Published.Equal(y.Published) &&
			x.ExternalSources == y.ExternalSources && !x.InstallScript && !y.InstallScript &&
			slices.EqualFunc(x.Files, y.Files, func(p, q ecosystem.File) bool {
				return p.Path == q.Path && p.Source == q.Source && slices.Equal(p.Hashes, q.Hashes) &&
					p.Published.Equal(q.Published)
			})
	})
}

func TestMetadataIndex(t *testing.T) {
	f := fetcherWith(map[string]string{"it/oa/itoa": itoaIndex})
	md, err := metadata(t, newAdapter(t), f, "it/oa/itoa")
	if err != nil {
		t.Fatal(err)
	}
	if string(md.Raw) != itoaIndex || !versionsEqual(md.Versions, itoaVersions()) {
		t.Errorf("Metadata = %+v", md)
	}
	if !slices.Equal(f.calls, []string{"it/oa/itoa", "config.json"}) {
		t.Errorf("fetched %q", f.calls)
	}
}

func TestMetadataDownload(t *testing.T) {
	f := fetcherWith(map[string]string{"it/oa/itoa": itoaIndex})
	md, err := metadata(t, newAdapter(t), f, "crates/itoa/1.0.0/download")
	if err != nil {
		t.Fatal(err)
	}
	if !versionsEqual(md.Versions, itoaVersions()[1:2]) || string(md.Raw) != itoaIndex {
		t.Errorf("Metadata = %+v", md.Versions)
	}
	for _, p := range []string{"crates/itoa/2.0.0/download", "crates/Itoa/1.0.0/download",
		"crates/itoa/1.0.0+b/download"} {
		_, err := metadata(t, newAdapter(t), f, p)
		wantCode(t, err, ecosystem.CodeNotFound)
	}
}

func TestMetadataNamesAndExternal(t *testing.T) {
	raw := mk("name", `"My_Crate"`, "vers", `"1.0.0"`, "cksum", zeroSum, "deps",
		`[{"name":"x","req":"^1","registry":"https://r.example/index"}]`) + "\n" +
		mk("name", `"My_Crate"`, "vers", `"1.1.0"`, "cksum", zeroSum) + "\n"
	f := fetcherWith(map[string]string{"my/_c/my_crate": raw})
	f.docs[configPath] = `{"dl":"https://r.example/{lowerprefix}/{crate}/{crate}-{version}.crate"}`
	md, err := metadata(t, newAdapter(t), f, "my/_c/my_crate")
	if err != nil {
		t.Fatal(err)
	}
	if len(md.Versions) != 2 {
		t.Fatalf("Metadata = %+v", md.Versions)
	}
	v0, v1 := md.Versions[0], md.Versions[1]
	if v0.Package != "my-crate" || v0.Files[0].Path != "crates/My_Crate/1.0.0/download" || !v0.ExternalSources ||
		v0.Files[0].Source != "https://r.example/my/_c/My_Crate/My_Crate-1.0.0.crate" || !v0.Published.IsZero() {
		t.Errorf("version 0 = %+v", v0)
	}
	if v1.Package != "my-crate" || v1.Files[0].Path != "crates/My_Crate/1.1.0/download" || v1.ExternalSources {
		t.Errorf("version 1 = %+v", v1)
	}
}

func TestMetadataWithoutHash(t *testing.T) {
	raw := mk("name", `"foo"`, "vers", `"1.0.0"`, "pubtime", `"2020-01-01T00:00:00Z"`) + "\n"
	f := fetcherWith(map[string]string{"3/f/foo": raw})
	md, err := metadata(t, newAdapter(t), f, "3/f/foo")
	if err != nil {
		t.Fatal(err)
	}
	if len(md.Versions) != 1 || len(md.Versions[0].Files) != 1 || md.Versions[0].Files[0].Hashes != nil {
		t.Errorf("Metadata = %+v", md.Versions)
	}
}

func TestMetadataConfig(t *testing.T) {
	f := newFakeFetcher()
	md, err := metadata(t, newAdapter(t), f, "config.json")
	if err != nil || md.Raw != nil || md.Versions != nil || len(f.calls) != 0 {
		t.Errorf("Metadata = %+v, %v; fetched %q", md, err, f.calls)
	}
}

func TestMetadataErrors(t *testing.T) {
	big := strings.Repeat(" ", maxIndexBytes+1)
	sum := zeroSum
	tests := []struct {
		what, path string
		docs       map[string]string
		errs       map[string]error
		code       string
	}{
		{"no crate", "it/oa/itoa", nil, nil, ecosystem.CodeNotFound},
		{"empty file", "it/oa/itoa", map[string]string{"it/oa/itoa": "\n\n"}, nil, ecosystem.CodeNotFound},
		{"index broken", "it/oa/itoa", nil, map[string]error{"it/oa/itoa": errBroken}, ""},
		{"index too large", "it/oa/itoa", map[string]string{"it/oa/itoa": big}, nil, ecosystem.CodeSizeLimit},
		{"index with too many lines", "it/oa/itoa", map[string]string{"it/oa/itoa": strings.Repeat("x\n", maxLines+1)},
			nil, ecosystem.CodeSizeLimit},
		{"index line too long", "it/oa/itoa", map[string]string{"it/oa/itoa": strings.Repeat("x", maxLineBytes+1)},
			nil, ecosystem.CodeSizeLimit},
		{"no usable line", "it/oa/itoa", map[string]string{"it/oa/itoa": "x\n"}, nil,
			ecosystem.CodeUpstreamUnavailable},
		{"one version twice", "it/oa/itoa", map[string]string{"it/oa/itoa": itoa100 + "\n" + itoa100}, nil,
			ecosystem.CodeUpstreamUnavailable},
		{"no config", "it/oa/itoa", map[string]string{"it/oa/itoa": itoaIndex, configPath: "<absent>"}, nil,
			ecosystem.CodeUpstreamUnavailable},
		{"config broken", "it/oa/itoa", map[string]string{"it/oa/itoa": itoaIndex},
			map[string]error{configPath: errBroken}, ""},
		{"config unusable", "it/oa/itoa", map[string]string{"it/oa/itoa": itoaIndex, configPath: `{"dl":1}`}, nil,
			ecosystem.CodeUpstreamUnavailable},
		{"config too large", "it/oa/itoa", map[string]string{"it/oa/itoa": itoaIndex,
			configPath: strings.Repeat(" ", maxConfigBytes+1)}, nil, ecosystem.CodeSizeLimit},
		{"dl gives no URL", "it/oa/itoa", map[string]string{"it/oa/itoa": itoaIndex, configPath: `{"dl":"/x"}`},
			nil, ecosystem.CodeUpstreamUnavailable},
		{"dl needs a checksum", "3/f/foo", map[string]string{"3/f/foo": mk("name", `"foo"`, "vers", `"1.0.0"`),
			configPath: `{"dl":"https://r.example/{sha256-checksum}"}`}, nil, ecosystem.CodeUpstreamUnavailable},
		{"download of a version without URL", "crates/foo/1.0.0/download", map[string]string{"3/f/foo": mk("name",
			`"foo"`, "vers", `"1.0.0"`), configPath: `{"dl":"https://r.example/{sha256-checksum}"}`}, nil,
			ecosystem.CodeUpstreamUnavailable},
		{"two spellings", "3/f/foo", map[string]string{"3/f/foo": mk("name", `"foo"`, "vers", `"1.0.0"`, "cksum",
			sum) + "\n" + mk("name", `"Foo"`, "vers", `"2.0.0"`, "cksum", sum)}, nil, ecosystem.CodeUpstreamUnavailable},
		{"download twice listed", "crates/foo/1.0.0/download", map[string]string{"3/f/foo": mk("name", `"foo"`,
			"vers", `"1.0.0"`, "cksum", sum) + "\n" + mk("name", `"foo"`, "vers", `"1.0.0+b"`, "cksum", sum)}, nil,
			ecosystem.CodeUpstreamUnavailable},
	}
	for _, tt := range tests {
		f := fetcherWith(nil)
		for k, v := range tt.docs {
			if v == "<absent>" {
				delete(f.docs, k)
				continue
			}
			f.docs[k] = v
		}
		for k, v := range tt.errs {
			f.errs[k] = v
		}
		_, err := metadata(t, newAdapter(t), f, tt.path)
		if err == nil {
			t.Errorf("%s: Metadata succeeded", tt.what)
			continue
		}
		if tt.code == "" {
			if !errors.Is(err, errBroken) {
				t.Errorf("%s: err = %v, want the error of the fetcher", tt.what, err)
			}
			continue
		}
		var ee *ecosystem.Error
		if !errors.As(err, &ee) || ee.Code != tt.code {
			t.Errorf("%s: err = %v, want code %s", tt.what, err, tt.code)
		}
		if strings.Contains(fmt.Sprint(ee.Msg), "{") {
			t.Errorf("%s: message holds upstream text: %q", tt.what, ee.Msg)
		}
	}
}

func TestMetadataRefusesForeignRequest(t *testing.T) {
	a := newAdapter(t)
	req := ecosystem.Request{Kind: ecosystem.KindMetadata, Package: "serde", Path: "it/oa/itoa"}
	if _, err := a.Metadata(t.Context(), newFakeFetcher(), req); err == nil {
		t.Error("Metadata accepted a request whose package does not match its path")
	}
}

// TestMetadataLeavesOutOtherPackages uses a name rule that keeps the case: a line whose name the rule maps to
// another package than the request is not a version of the request. The index path is lower case, so the line
// MyCrate is no version of the package mycrate, and the file has no usable line.
func TestMetadataLeavesOutOtherPackages(t *testing.T) {
	a, err := New(Options{Normalize: func(n string) (string, error) { return n, nil }, VersionKey: testKey})
	if err != nil {
		t.Fatal(err)
	}
	raw := mk("name", `"MyCrate"`, "vers", `"1.0.0"`, "cksum", zeroSum) + "\n"
	f := fetcherWith(map[string]string{"my/cr/mycrate": raw})
	_, err = metadata(t, a, f, "my/cr/mycrate")
	wantCode(t, err, ecosystem.CodeUpstreamUnavailable)
	md, err := metadata(t, a, f, "crates/MyCrate/1.0.0/download")
	if err != nil || len(md.Versions) != 1 || md.Versions[0].Package != "MyCrate" {
		t.Errorf("Metadata = %+v, %v", md.Versions, err)
	}
	if _, err := a.version(line{name: "Other", vers: "1.0.0"}, "https://r.example", "MyCrate"); err == nil {
		t.Error("version accepted a line of another package")
	}
}
