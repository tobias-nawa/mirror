// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package entries

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/store"
)

func viewSettings() *config.Settings {
	s := config.Defaults()
	s.Mirrors["npm-main"] = &config.Mirror{Type: "npm"}
	s.Mirrors["npm-main"].Policy.Allow = []config.Rule{{Package: "left-pad", Version: "1.3.0", Reason: "fix"}}
	s.Mirrors["oci-main"] = &config.Mirror{Type: "oci"}
	s.Mirrors["oci-main"].Policy.Deny = []config.Rule{{Package: "library/x", Reason: "r"}}
	s.Types["pypi"] = &config.TypeSettings{Policy: config.Policy{Deny: []config.Rule{{Package: "Evil_Pkg",
		Version: "v1.0", Reason: "typosquat"}}}}
	s.Types["npm"] = nil
	return s
}

// TestDBView: an entry of the database is in force on a package type and on a mirror of its type; on a mirror the
// config does not hold, on a mirror of another type, and with database.ignore_settings it is not.
func TestDBView(t *testing.T) {
	s := viewSettings()
	e := row(store.LevelMirror, "npm-main", "npm", "axios", "1.14.1")
	e.ID = 7
	v := DBView(e, s)
	if v.ID != "7" || v.Mirror != "npm-main" || v.Type != "" || v.Source != SourceDatabase || !v.InForce {
		t.Errorf("%+v", v)
	}
	for _, c := range []struct {
		name string
		e    store.PolicyEntry
		want bool
	}{
		{"type level", row(store.LevelType, "go", "go", "x.com/y", ""), true},
		{"removed mirror", row(store.LevelMirror, "gone", "npm", "a", ""), false},
		{"mirror of another type", row(store.LevelMirror, "npm-main", "pypi", "a", ""), false},
	} {
		if got := DBView(c.e, s).InForce; got != c.want {
			t.Errorf("%s: in force %v", c.name, got)
		}
	}
	s.Database.IgnoreSettings = true
	ignored := DBView(e, s)
	if ignored.InForce || ignored.ETag == v.ETag {
		t.Errorf("with ignore_settings: %+v", ignored)
	}
}

// TestETag: the ETag is the first 32 hex digits of the sha256 of the answer without etag, the same on every read,
// and another for another entry.
func TestETag(t *testing.T) {
	e := row(store.LevelType, "npm", "npm", "axios", "")
	e.ID = 1
	v := DBView(e, viewSettings())
	answer := `{"id":"1","type":"npm","package":"axios","reason":"r","source":"database","in_force":true,` +
		`"created_by":"token:1111222233334444","created_at":"2026-12-21T09:00:00Z"}`
	sum := sha256.Sum256([]byte(answer))
	if want := `"` + hex.EncodeToString(sum[:16]) + `"`; v.ETag != want {
		t.Errorf("ETag %s, want %s", v.ETag, want)
	}
	e.ID = 2
	if DBView(e, viewSettings()).ETag == v.ETag {
		t.Error("two entries share an ETag")
	}
}

// TestFromFile: an entry of the file shows the name the policy compares and has the key of an entry of the
// database with the same meaning; its id is stable. An entry of a package type without rules has no key.
func TestFromFile(t *testing.T) {
	s := viewSettings()
	deny := FromFile(s, store.DenyEntries)
	allow := FromFile(s, store.AllowEntries)
	if len(deny) != 2 || len(allow) != 1 {
		t.Fatalf("%d deny, %d allow", len(deny), len(allow))
	}
	r, _ := RulesOf("pypi")
	for _, f := range deny {
		switch f.View.Type {
		case "pypi":
			key, _, _ := Key(r, store.DenyEntries, store.LevelType, "pypi", entryOf("evil-pkg", "1.0.0"))
			if f.View.Package != "evil-pkg" || f.Key != key || !f.View.InForce || !strings.HasPrefix(f.View.ID, "f") {
				t.Errorf("pypi entry: %+v %q", f, f.Key)
			}
		default:
			if f.View.Mirror != "oci-main" || f.Key != "" || f.View.Package != "library/x" {
				t.Errorf("oci entry: %+v", f)
			}
		}
	}
	if again := FromFile(s, store.AllowEntries); again[0].View != allow[0].View || allow[0].View.Mirror != "npm-main" {
		t.Errorf("%+v, then %+v", allow[0].View, again[0].View)
	}
}
