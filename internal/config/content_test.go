// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

func TestContentChanges(t *testing.T) {
	f := newFileSetup(t)
	f.write("user.crt", "cert 1", 0o644)
	f.write("user.key", "key 1", 0o600)
	f.write("ca.pem", "ca 1", 0o644)
	f.write("secret", "secret 1", 0o600)
	s := mustLoad(t, f.base()+"[user]\npublic_url = \"https://a\"\ntls = \"certificate\"\ntls_cert_file = "+
		lit(f.path("user.crt"))+"\ntls_key_file = "+lit(f.path("user.key"))+"\n[admin]\npublic_url = \"https://b\"\n"+
		"[oidc]\nissuer = \"https://login.example.com/\"\nclient_id = \"mirror\"\nclient_secret = "+
		lit("file:"+f.path("secret"))+"\n[oidc.role_map]\nadmins = \"admin\"\n"+privateMirror+"upstream_ca_file = "+
		lit(f.path("ca.pem"))+"\n")
	old := s.Contents()
	if len(old) != 4 {
		t.Fatalf("contents = %v", old)
	}
	if got := ContentChanges(old, s.Contents()); len(got) != 0 {
		t.Errorf("unchanged files: %+v", got)
	}
	f.write("user.crt", "cert 2", 0o644)
	f.write("user.key", "key 2", 0o600)
	f.write("ca.pem", "ca 2", 0o644)
	f.write("secret", "secret 2", 0o600)
	got := ContentChanges(old, s.Contents())
	sum := func(v string) string {
		h := sha256.Sum256([]byte(v))
		return "sha256:" + hex.EncodeToString(h[:])
	}
	want := []Change{
		{Key: "mirrors.p.upstream_ca_file (content)", Old: sum("ca 1"), New: sum("ca 2")},
		{Key: "oidc.client_secret (content)", New: "content changed"},
		{Key: "user.tls_cert_file (content)", Old: sum("cert 1"), New: sum("cert 2")},
		{Key: "user.tls_key_file (content)", New: "content changed"},
	}
	if len(got) != len(want) {
		t.Fatalf("changes = %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("change %d = %+v, want %+v", i, got[i], want[i])
		}
		if strings.Contains(got[i].Old+got[i].New, "secret 2") || strings.Contains(got[i].Old+got[i].New, "key 2") {
			t.Errorf("a change shows a secret: %+v", got[i])
		}
	}
	// A file that cannot be read is left out, and a key without an old content shows only as a change of the path.
	if err := os.Remove(f.path("ca.pem")); err != nil {
		t.Fatal(err)
	}
	if got := ContentChanges(map[string]Content{}, s.Contents()); len(got) != 0 {
		t.Errorf("changes without old contents: %+v", got)
	}
}

func TestReadFile(t *testing.T) {
	f := newFileSetup(t)
	big := f.write("big", strings.Repeat("x", 11), 0o644)
	if _, err := ReadFile(big, false, 10); err == nil || !strings.Contains(err.Error(), "larger than 10 bytes") {
		t.Errorf("a large file: %v", err)
	}
	if _, err := ReadFile(f.dir, false, 10); err == nil || strings.Contains(err.Error(), f.dir) {
		t.Errorf("a folder: %v", err)
	}
	if data, err := ReadFile(big, false, 11); err != nil || len(data) != 11 {
		t.Errorf("ReadFile = %d bytes, %v", len(data), err)
	}
}
