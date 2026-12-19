// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package cargo

import (
	"bytes"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// FuzzParse feeds request paths to Parse. Whatever it accepts must be rebuilt byte for byte from the checked
// values, so no byte of the client reaches an upstream request or a URL unchecked.
func FuzzParse(f *testing.F) {
	for _, s := range []string{"config.json", "1/a", "3/s/syn", "it/oa/itoa", "se/rd/serde_json",
		"crates/MyCrate/0.1.0-rc.1+b/download", "it/oa/../../x", "crates/a/1.0.0/download/", "3/S/syn", "1/a\x00"} {
		f.Add(s)
	}
	a := newAdapter(f)
	f.Fuzz(func(t *testing.T, path string) {
		req, err := a.Parse("GET", path, "")
		if err != nil {
			return
		}
		tg, pkg, err := a.parsePath(path)
		if err != nil || tg.path() != path || pkg != req.Package || req.Path != path {
			t.Fatalf("Parse accepted %q, which rebuilds as %q (%v)", path, tg.path(), err)
		}
		if strings.ContainsAny(path, "\x00\\%?# :") || strings.Contains(path, "..") {
			t.Fatalf("accepted %q", path)
		}
		checkParsed(t, tg, req)
	})
}

// checkParsed fails when a parsed request does not have the kind, the name, and the version of its endpoint.
func checkParsed(t *testing.T, tg target, req ecosystem.Request) {
	t.Helper()
	switch tg.ep {
	case epConfig:
		if req.Kind != ecosystem.KindMetadata || req.Package != "" || req.Form != MediaJSON {
			t.Fatalf("config.json parsed as %+v", req)
		}
	case epIndex:
		if req.Kind != ecosystem.KindMetadata || !checkName(tg.name) || tg.name != strings.ToLower(tg.name) {
			t.Fatalf("index %q parsed as %+v", req.Path, req)
		}
	default:
		if _, err := testKey(req.Version); req.Kind != ecosystem.KindFile || err != nil || !checkName(tg.name) {
			t.Fatalf("download %q parsed as %+v", req.Path, req)
		}
	}
}

// FuzzIndex feeds index files to the parser and the renderer. Every rendered line must be a line of the upstream
// file, byte for byte, of a version the metadata names with its hash, and no version may appear twice.
func FuzzIndex(f *testing.F) {
	f.Add([]byte(itoaIndex), "1.0.0")
	f.Add([]byte(itoa100+"\n"+itoa100), "")
	f.Add([]byte(mk("name", `"Itoa"`, "vers", `"1.0.0+b"`, "cksum", zeroSum, "v", `2`)+"\r\n\nx"), "1.0.0+b")
	f.Add([]byte(mk("name", `"itoa"`, "vers", `"1.0.0"`, "name", `"itoa"`)), "")
	a := newAdapter(f)
	f.Fuzz(func(t *testing.T, raw []byte, hide string) {
		lines, listed, err := a.parseIndex(raw, "itoa")
		if err != nil {
			return
		}
		if len(lines) > listed {
			t.Fatalf("%d usable lines of %d", len(lines), listed)
		}
		for _, l := range lines {
			if strings.ToLower(l.name) != "itoa" || !bytes.Contains(raw, l.raw) || bytes.ContainsRune(l.raw, '\n') {
				t.Fatalf("line %+v", l)
			}
		}
		versions := a.versions(lines, "https://static.crates.io/crates", "itoa")
		md := ecosystem.Metadata{Raw: raw, Versions: versions}
		req := ecosystem.Request{Kind: ecosystem.KindMetadata, Package: "itoa", Path: "it/oa/itoa", Form: MediaIndex}
		var b bytes.Buffer
		err = a.Render(&b, req, md, map[string]bool{hide: true}, mirrorBase)
		if errors.Is(err, ecosystem.ErrHidden) || err != nil {
			if b.Len() != 0 {
				t.Fatalf("Render wrote %d bytes and returned %v", b.Len(), err)
			}
			return
		}
		checkRendered(t, a, raw, b.Bytes(), hide)
	})
}

// checkRendered parses the answer again: it must hold only usable lines of raw, with a hash, none hidden.
func checkRendered(t *testing.T, a *Adapter, raw, out []byte, hide string) {
	t.Helper()
	got, listed, err := a.parseIndex(out, "itoa")
	if err != nil || len(got) != listed || !bytes.HasSuffix(out, []byte("\n")) {
		t.Fatalf("the answer %q is not a clean index file: %d of %d lines, %v", out, len(got), listed, err)
	}
	for _, l := range got {
		if l.vers == hide || l.cksum == "" || !bytes.Contains(raw, l.raw) {
			t.Fatalf("listed %+v", l)
		}
	}
}

// FuzzConfig feeds config.json files and lines to the download URL builder. Every URL it gives is an absolute
// http or https URL with a host and without user information or fragment.
func FuzzConfig(f *testing.F) {
	f.Add([]byte(cratesConfig), "MyCrate", "1.0.0")
	f.Add([]byte(`{"dl":"https://r.example/{prefix}/{lowerprefix}/{crate}/{version}?c={sha256-checksum}"}`), "a", "1.0.0")
	f.Add([]byte(`{"dl":"https://{crate}@r.example/"}`), "u", "1.0.0")
	f.Add([]byte(`{"dl":"https://r.example/#{crate}"}`), "abc", "1.0.0")
	f.Fuzz(func(t *testing.T, raw []byte, name, vers string) {
		dl, err := parseConfig(raw)
		if err != nil {
			return
		}
		if !checkName(name) || !versionChars(vers) {
			return
		}
		s, err := downloadURL(dl, line{name: name, vers: vers, cksum: sum100})
		if err != nil {
			return
		}
		u, err := url.Parse(s)
		if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.User != nil ||
			strings.Contains(s, "#") || len(s) > maxURLLen {
			t.Fatalf("downloadURL(%q) = %q", dl, s)
		}
	})
}
