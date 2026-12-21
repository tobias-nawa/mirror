// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package mirrors

import (
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/config"
)

// FuzzLoad renders keys with any text as a config file and loads it: no text of a request may add a key, a table,
// or a mirror to the file, so a mirror that loads has exactly the values that were sent.
func FuzzLoad(f *testing.F) {
	for _, s := range []string{"https://a.example/", "x\"\n[mirrors.y]\ntype = \"npm\"", "\\", "\x00", "\U000E0001",
		"a''' b", "7d"} {
		f.Add(s, s)
	}
	cur, err := config.Load("mirror.toml", []byte(fileText))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, upstream, user string) {
		k := Keys{"type": "npm", "upstream": upstream, "upstream_user": user, "policy.reason": user}
		m, err := load(cur, "x", k)
		if err != nil {
			return
		}
		if m.Upstream != upstream || m.UpstreamUser != user || !m.Database {
			t.Fatalf("loaded %q %q from %q %q", m.Upstream, m.UpstreamUser, upstream, user)
		}
	})
}

// FuzzDecodeValue reads any stored value: it is a string, a bool, or a list of strings, or an error.
func FuzzDecodeValue(f *testing.F) {
	for _, s := range []string{`"a"`, `true`, `["a"]`, `[1]`, `{}`, `null`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		v, err := decodeValue(raw)
		if err != nil {
			return
		}
		switch v.(type) {
		case string, bool, []string:
		default:
			t.Fatalf("%q decodes to %T", raw, v)
		}
	})
}

// FuzzCheckCA checks any PEM: one that passes holds only CERTIFICATE blocks.
func FuzzCheckCA(f *testing.F) {
	f.Add("-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----\n")
	f.Add("-----BEGIN PRIVATE KEY-----\nMA==\n-----END PRIVATE KEY-----\n")
	f.Fuzz(func(t *testing.T, s string) {
		if checkCA(Keys{"upstream_ca_pem": s, "upstream_private_host": "h"}) == nil &&
			strings.Contains(s, "PRIVATE") && !strings.Contains(s, "-----BEGIN CERTIFICATE-----") {
			t.Fatalf("passed: %q", s)
		}
	})
}
