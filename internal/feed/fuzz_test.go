// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// FuzzParseRecord feeds bytes to ParseRecord. It must not panic, every error must carry the package prefix, and an
// accepted record must keep its promises: a valid id, entries that report every version they list.
func FuzzParseRecord(f *testing.F) {
	f.Add(rec(affected("npm", "chalk", `"versions":["5.6.1"]`)))
	f.Add(rec(`"schema_version":"1.7.3"`, `"aliases":["GHSA-1"]`, `"withdrawn":"2025-10-01T00:00:00Z"`,
		affected("PyPI", "x", ranges("ECOSYSTEM", "introduced:0"))))
	f.Add(rec(affected("Go", "example.com/m", ranges("SEMVER", "introduced:1.0.0", "fixed:1.2.0", "limit:*"))))
	f.Add(rec(affected("crates.io", "c", ranges("SEMVER", "introduced:0", "last_affected:0.1.0-rc.1"))))
	f.Add(rec(`"affected":[{"ranges":[{"type":"GIT","repo":"r","events":[{"introduced":"0"},{"fixed":"abc"}]}]}]`))
	f.Add(rec(`"database_specific":{"a":[1e400,{"b":null}]}`))
	f.Add(rec(`"id":"x"`))
	f.Add([]byte(`{"id":"MAL-1","modified":"2025-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"a\ud800"}}]}`))
	f.Add([]byte(nest(40)))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := ParseRecord(data)
		if err != nil {
			if !strings.HasPrefix(err.Error(), "feed: record") {
				t.Fatalf("error without the prefix: %v", err)
			}
			return
		}
		if checkID(r.ID) != nil || r.Modified.IsZero() {
			t.Fatalf("accepted record with id %q and modified %v", r.ID, r.Modified)
		}
		for _, e := range r.Malware(time.Time{}) {
			for _, v := range e.Versions {
				if e.Check(v) != Reported {
					t.Fatalf("listed version %q not reported", v)
				}
			}
			e.Check("1.0.0")
			e.Check("")
		}
	})
}

// FuzzReadModifiedIDs feeds a list and a time to ReadModifiedIDs. It must not panic, and an accepted list is newest
// first, with no line older than since and every id in the character set.
func FuzzReadModifiedIDs(f *testing.F) {
	f.Add([]byte(modifiedList), int64(0))
	f.Add([]byte(modifiedList), time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC).Unix())
	f.Add([]byte("2026-12-18T10:00:00Z,MAL-1\r\n\n"), int64(0))
	f.Add([]byte("2026-12-18T10:00:00Z,npm/MAL-1\n"), int64(0))
	f.Add([]byte("2026-12-18T10:00:00.999999999Z,..\n"), int64(-1))
	f.Fuzz(func(t *testing.T, list []byte, since int64) {
		s := time.Unix(since, 0).UTC()
		got, err := ReadModifiedIDs(bytes.NewReader(list), s)
		if err != nil {
			if !strings.HasPrefix(err.Error(), "feed: modified list") {
				t.Fatalf("error without the prefix: %v", err)
			}
			return
		}
		for i, m := range got {
			if checkID(m.ID) != nil || m.Modified.Before(s) || (i > 0 && m.Modified.After(got[i-1].Modified)) {
				t.Fatalf("line %d: %+v", i, m)
			}
		}
	})
}

// FuzzCompareSemver checks that the order of two versions that parse is antisymmetric and that a version equals
// itself.
func FuzzCompareSemver(f *testing.F) {
	f.Add("1.0.0-alpha.1", "1.0.0-alpha.beta")
	f.Add("1.0.0+a", "1.0.0")
	f.Add("10.0.0", "9.0.0-rc.1")
	f.Fuzz(func(t *testing.T, a, b string) {
		va, okA := parseSemver(a)
		vb, okB := parseSemver(b)
		if !okA || !okB {
			return
		}
		if compareSemver(va, vb) != -compareSemver(vb, va) || compareSemver(va, va) != 0 {
			t.Fatalf("order of %q and %q is not antisymmetric", a, b)
		}
	})
}

// FuzzVersionKey checks that the key of a version is a fixed point: a key read again gives itself. Otherwise a
// listed version and its normalized spelling could get different keys.
func FuzzVersionKey(f *testing.F) {
	for _, v := range []string{"v1.2.3+incompatible", "1.0.0-Beta+x", "1.01.0.0-rc.1", "0!1.0-ALPHA-1.post2-dev+L-01", "1.0.0",
		strings.Repeat("1.", 122) + "1crdev"} {
		f.Add(v)
	}
	f.Fuzz(func(t *testing.T, v string) {
		for _, typ := range []string{"go", "npm", "cargo", "nuget", "pypi", "maven"} {
			key, ok := versionKey(typ, v)
			if !ok {
				continue
			}
			if again, ok := typeKey(typ, key); !ok || again != key {
				t.Fatalf("%s: key of %q is %q, its key is %q (%v)", typ, v, key, again, ok)
			}
		}
	})
}
