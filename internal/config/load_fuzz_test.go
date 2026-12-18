// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"reflect"
	"testing"
	"time"
)

// FuzzLoad checks Load on top of the parser: it never panics, every finding is in the file, the same file gives the
// same settings, and settings that loaded can be shown and checked for warnings.
func FuzzLoad(f *testing.F) {
	f.Add([]byte(DefaultFile))
	for _, b := range docBlocks(f) {
		f.Add([]byte("version = 1\n" + b))
	}
	for _, list := range [][]string{
		{npmMirror, privateMirror, releasesOn + npmMirror + exemption("malware_releases", nil)},
		{"[policy]\ncooldown = \"1d\"\nreason = \"r\"\n[types.npm.policy]\ndry_run = true\ndry_run_until = \"never\"\n"},
		{"[cache]\nmax_size = \"5GB\"\n[types.oci.cache]\nmax_artifact_size = \"1GB\"\n[[pins]]\nmirror = \"x\"\n"},
		{oidcBase + "[oidc.role_map]\na = \"admin\"\n", "[repository]\ntls = \"proxy\"\ntrusted_proxies = [\"::1\"]\n"},
	} {
		for _, in := range list {
			f.Add([]byte("version = 1\n" + in))
		}
	}
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := Load("f.toml", data)
		if err != nil {
			checkFindings(t, data, err)
			return
		}
		again, err := Load("f.toml", data)
		if err != nil || !reflect.DeepEqual(values(s), values(again)) {
			t.Fatalf("a second Load of the same file differs: %v", err)
		}
		if len(s.Lines()) < 60 {
			t.Fatalf("Lines has %d lines", len(s.Lines()))
		}
		for _, w := range s.Warnings(now) {
			if w.File != "f.toml" || w.Msg == "" {
				t.Fatalf("warning out of range: %v", w)
			}
		}
	})
}
