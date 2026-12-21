// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/certs"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/hostcall"
)

const apiOff = "\n[user]\napi = false\n"

func TestConfigReloadConfirmation(t *testing.T) {
	r, path, write := reloadMirror(t, "")
	me := r.url("user", "/api/v1/me")
	write(apiOff)
	// --check lists what would stop and changes nothing.
	code, out, _ := cli("config", "reload", "--check", "--config", path)
	if code != exitOK || !strings.Contains(out, "would stop serving:\n  user.api turns off\n") {
		t.Errorf("reload --check = %d, %q", code, out)
	}
	// Without a terminal and without --yes nothing changes; an answer other than y on a terminal changes nothing.
	for _, c := range []struct {
		answer   string
		terminal bool
		want     string
	}{{"", false, "no terminal to ask; pass --yes"}, {"n\n", true, "canceled; nothing changed"}} {
		answering(t, c.answer, c.terminal)
		code, out, errOut := cli("config", "reload", "--config", path)
		if code != exitFail || out != "" || !strings.Contains(errOut, "user.api turns off") ||
			!strings.Contains(errOut, c.want) {
			t.Errorf("reload with %q = %d, %q, %q", c.answer, code, out, errOut)
		}
		if status, _ := r.get(me, ""); status == http.StatusNotFound || len(reloadEntries(t, r)) != 0 {
			t.Fatal("a reload that was not confirmed changed the mirror")
		}
	}
	answering(t, "y\n", true)
	code, out, errOut := cli("config", "reload", "--config", path)
	if code != exitOK || !strings.Contains(out, "stopped serving:\n  user.api turns off\n") {
		t.Fatalf("reload with y = %d, %q, %q", code, out, errOut)
	}
	r.want(me, "", http.StatusNotFound, "")
}

// TestReloadConfigRefusesUnconfirmedStops checks the rule in the server: a call without the confirmation, or with a
// confirmation of other lines, stops nothing.
func TestReloadConfigRefusesUnconfirmedStops(t *testing.T) {
	t.Parallel()
	r, path, write := reloadMirror(t, "")
	write(apiOff + "\n[auth]\nlocal_accounts = false\n")
	file := resolvedPath(path)
	for _, c := range []struct {
		confirmed bool
		stops     []string
	}{{false, nil}, {true, nil}, {true, []string{"user.api turns off"}}} {
		_, cerr := r.n.ReloadConfig(context.Background(), testCaller,
			hostcall.ConfigReloadArgs{File: file, Stops: c.stops}, c.confirmed)
		if cerr == nil || !strings.Contains(cerr.Message, "did not confirm") {
			t.Errorf("%+v: %+v", c, cerr)
		}
	}
	if !r.n.settings().User.API || len(reloadEntries(t, r)) != 0 {
		t.Fatal("an unconfirmed reload changed the mirror")
	}
	res, cerr := r.n.ReloadConfig(context.Background(), testCaller, hostcall.ConfigReloadArgs{File: file,
		Stops: []string{"user.api turns off", "auth.local_accounts turns off: the sessions of local accounts end"}},
		true)
	if cerr != nil || len(res.Head.Stops) != 2 || r.n.settings().User.API {
		t.Errorf("a confirmed reload = %+v, %+v", res.Head, cerr)
	}
}

func TestStopsOf(t *testing.T) {
	t.Parallel()
	r, _, _ := reloadMirror(t, "\n[mirrors.lab]\ntype = \"pypi\"\nupstream = \"https://pypi.example/simple/\"\n",
		func(o *startOptions) { o.upstreams = nil })
	old := r.n.settings()
	next := *old
	next.Mirrors = nil
	next.Repository.Port++
	next.Admin.WebUI, next.Admin.API = false, false
	got := strings.Join(stopsOf(old, &next), "\n")
	for _, want := range []string{"the repository port moves from", "the admin port closes", "mirror npmjs is removed",
		"mirror lab is removed", "no mirror serves the package type npm", "no mirror serves the package type pypi"} {
		if !strings.Contains(got, want) {
			t.Errorf("stops %q, want %q", got, want)
		}
	}
	next = *old
	next.Mirrors = map[string]*config.Mirror{"npmjs": old.Mirrors["npmjs"], "lab": {Type: "npm"}}
	if got := strings.Join(stopsOf(old, &next), "\n"); got != "mirror lab serves npm in place of pypi\n"+
		"no mirror serves the package type pypi" {
		t.Errorf("stops %q", got)
	}
	if got := stopsOf(old, old); len(got) != 0 {
		t.Errorf("stops of no change: %q", got)
	}
}

// TestConfigReloadFileContents checks that a renewed certificate shows as the change of its fingerprint, and a new
// private key only as a change of its content, in --check and in the audit log entry.
func TestConfigReloadFileContents(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	crt, key := filepath.Join(dir, "user.crt"), filepath.Join(dir, "user.key")
	install := func() [sha256.Size]byte { return installPair(t, crt, key) }
	first := install()
	r, path, _ := reloadMirror(t, fmt.Sprintf("\n[user]\ntls = \"certificate\"\ntls_cert_file = %q\n"+
		"tls_key_file = %q\n", filepath.ToSlash(crt), filepath.ToSlash(key)))
	keyBefore, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	second := install()
	old, next := "sha256:"+hex.EncodeToString(first[:]), "sha256:"+hex.EncodeToString(second[:])
	code, out, errOut := cli("config", "reload", "--check", "--config", path)
	if code != exitOK || !strings.Contains(out, "user.tls_cert_file (content)  "+old+"  -> "+next) ||
		!strings.Contains(out, "user.tls_key_file (content)") || !strings.Contains(out, "-> content changed") {
		t.Fatalf("reload --check = %d, %q, %q", code, out, errOut)
	}
	mustReload(t, path)
	got := reloadEntries(t, r)
	if len(got) != 1 || !hasChange(got[0].changes, "user.tls_cert_file (content)", old, next) ||
		!hasChange(got[0].changes, "user.tls_key_file (content)", "", "content changed") {
		t.Errorf("entries %+v", got)
	}
	keyAfter, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, export := tokenEntries(t, r); strings.Contains(export, string(keyAfter[30:60])) ||
		strings.Contains(export, string(keyBefore[30:60])) {
		t.Error("the audit log holds a part of a private key")
	}
}

// installPair writes the intermediate certificate of a new CA and its key to crt and key, and returns the hash of the
// certificate.
func installPair(t *testing.T, crt, key string) [sha256.Size]byte {
	t.Helper()
	ca := filepath.Join(t.TempDir(), "ca")
	if _, err := certs.LoadOrCreate(ca, []string{"localhost", "127.0.0.1", "::1"}, certs.Options{}); err != nil {
		t.Fatal(err)
	}
	var sum [sha256.Size]byte
	for _, f := range [][2]string{{"ca-issuer.crt", crt}, {"ca.key", key}} {
		data, err := os.ReadFile(filepath.Join(ca, f[0]))
		if err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(f[1])
		writeAt(t, f[1], string(data))
		if f[1] == crt {
			sum = sha256.Sum256(data)
		}
	}
	return sum
}

// TestShutdownWaitsForAReloadUntilItsEnd checks that a stop does not wait past its own end for a reload that holds
// the lock.
func TestShutdownWaitsForAReloadUntilItsEnd(t *testing.T) {
	t.Parallel()
	r, _, _ := reloadMirror(t, "")
	r.n.reloadMu.Lock()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.n.shutdown(ctx) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "a reload did not end before the stop") {
			t.Errorf("shutdown = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the stop waits for the reload lock past its end")
	}
	r.n.reloadMu.Unlock()
}

// TestConfigReloadReadsTheResolvedFile checks that the reload reads the file that the link names at the call, and
// names that file in its findings and in the audit log.
func TestConfigReloadReadsTheResolvedFile(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	target := testConfig(t, root, fmt.Sprintf("\n[host]\nsocket_dir = %q\n", filepath.ToSlash(socketDir(t))))
	link := filepath.Join(t.TempDir(), "link.toml")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("no symbolic link: %v", err)
	}
	r := startServe(t, link, newFakeRegistry(t), func(o *startOptions) { o.noLocal = false })
	text, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, append(text, "cooldwon = 1\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	_, cerr := r.n.ReloadConfig(context.Background(), testCaller,
		hostcall.ConfigReloadArgs{File: resolvedPath(link)}, false)
	if cerr == nil || !strings.HasPrefix(cerr.Message, resolvedPath(target)+":") {
		t.Errorf("a finding = %+v, want it to name %s", cerr, resolvedPath(target))
	}
	if err := os.WriteFile(target, append(text, "[log]\nlevel = \"debug\"\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	mustReload(t, link)
	if got := reloadEntries(t, r); len(got) != 1 || got[0].note("file") != resolvedPath(target) {
		t.Errorf("entries %+v", got)
	}
}

func TestConfigReloadLogsWarningsAsAttributes(t *testing.T) {
	t.Parallel()
	r, path, write := reloadMirror(t, "")
	write(expiredExemption)
	logged := len(r.stderr.String())
	mustReload(t, path)
	tail := r.stderr.String()[logged:]
	if !strings.Contains(tail, `msg="config file warning" finding=`) || strings.Contains(tail, `msg="`+path) {
		t.Errorf("log after the reload:\n%s", tail)
	}
}
