// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

func TestFileHostRefused(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{
		{name: "here.tar.gz", content: "a"},
		{name: "there.tar.gz", content: "b", host: "files.attacker.example"},
	}})
	status, body := e.get("meta/demo", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	if !strings.Contains(body, "here.tar.gz") || strings.Contains(body, "there.tar.gz") {
		t.Errorf("body = %q, want the file on the upstream host only", body)
	}
	status, body = e.get("file/demo@1.0/there.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, codeFileHostRefused)
	if e.up.count("/files/demo/there.tar.gz") != 0 {
		t.Error("a file on a refused host was fetched")
	}
	x := e.entries()
	if last := x[len(x)-1]; last.Kind != "package.block" || last.Code != codeFileHostRefused ||
		strings.Contains(string(last.Details), "check") {
		t.Errorf("audit entry = %+v", last)
	}
	// A dry run serves what the cooldown blocks, never a file on a refused host.
	yes := true
	end := config.DryRunEnd{Time: testNow.Add(24 * time.Hour)}
	e = newEnv(t, "pypi", func(s *config.Settings) {
		s.Mirrors["main"].Policy.DryRun, s.Mirrors["main"].Policy.DryRunUntil = &yes, &end
	})
	e.publish("demo", ver{v: "1.0", published: young, files: []upFile{
		{name: "there.tar.gz", content: "b", host: "files.attacker.example"}}})
	status, body = e.get("file/demo@1.0/there.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, codeFileHostRefused)
}

func TestFileHostsAllowed(t *testing.T) {
	e := newEnv(t, "pypi", func(s *config.Settings) {
		s.Mirrors["main"].UpstreamFileHosts = []string{"files.example.com"}
	})
	e.adapter.hosts = map[string][]string{"127.0.0.1": {"declared.example"}}
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{
		{name: "listed.tar.gz", content: "a", host: "files.example.com"},
		{name: "declared.tar.gz", content: "b", host: "declared.example"},
		{name: "other.tar.gz", content: "c", host: "other.example"},
	}})
	for _, f := range []string{"listed.tar.gz", "declared.tar.gz"} {
		status, body := e.get("file/demo@1.0/"+f, goodToken)
		wantStatus(t, status, body, http.StatusOK, "")
	}
	status, body := e.get("file/demo@1.0/other.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, codeFileHostRefused)
}

func TestFileHostAllowedURLs(t *testing.T) {
	e := newEnv(t, "pypi", func(s *config.Settings) {
		s.Mirrors["main"].UpstreamFileHosts = []string{"files.example.com"}
	})
	r := &request{c: e.core, m: e.core.state.Load().mirrors["main"], a: e.adapter}
	up, err := url.Parse(e.up.URL)
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string]bool{
		"files/a":                                   true,
		e.up.URL + "/files/a":                       true,
		"https://files.example.com/a":               true,
		"https://FILES.example.com:443/a":           true,
		"http://files.example.com/a":                false,
		"https://files.example.com:8443/a":          false,
		"https://example.com/a":                     false,
		"https://" + up.Host + "/a":                 false,
		"http://" + up.Hostname() + ":1/a":          false,
		"ftp://files.example.com/a":                 false,
		"https://user" + "@files.example.com/a":     false,
		fmt.Sprintf("http://%s/a", up.Hostname()):   up.Port() == "80",
		"https://sub.files.example.com/a":           false,
		"https://files.example.com.attacker.test/a": false,
	}
	for source, want := range tests {
		if got := r.fileHostAllowed(source); got != want {
			t.Errorf("fileHostAllowed(%q) = %v, want %v", source, got, want)
		}
	}
	if port(&url.URL{Scheme: "http", Host: "a"}) != "80" || port(&url.URL{Scheme: "https", Host: "a"}) != "443" {
		t.Error("default ports")
	}
}

// stated returns the hashes the metadata states for f.
func stated(f upFile) []ecosystem.Hash {
	algs := f.hashes
	if len(algs) == 0 {
		algs = []string{algSHA512}
	}
	var out []ecosystem.Hash
	for _, alg := range algs {
		switch alg {
		case algSHA512:
			s := sha512.Sum512([]byte(f.content))
			out = append(out, ecosystem.Hash{Algorithm: alg, Value: hex.EncodeToString(s[:])})
		case algSHA256:
			s := sha256.Sum256([]byte(f.content))
			out = append(out, ecosystem.Hash{Algorithm: alg, Value: hex.EncodeToString(s[:])})
		case "other":
			out = append(out, ecosystem.Hash{Algorithm: "md5", Value: "00"})
		}
	}
	return out
}

// TestFileAccept: the core fetches a file with the Accept header the adapter names for it, as a registry needs for
// an OCI image index by digest.
func TestFileAccept(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{
		{name: "index", content: "i", accept: "application/vnd.oci.image.index.v1+json"}}})
	status, body := e.get("file/demo@1.0/index", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
}
