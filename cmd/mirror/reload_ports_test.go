// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
)

// mustReload runs `mirror config reload` with flags and fails the test unless it ends with exit code 0.
func mustReload(t *testing.T, path string, flags ...string) {
	t.Helper()
	if code, out, errOut := cli(append([]string{"config", "reload", "--config", path}, flags...)...); code != exitOK {
		t.Fatalf("reload = %d, %q, %q", code, out, errOut)
	}
}

// portOpen reports whether the port name of r has a server.
func (r *running) portOpen(name string) bool {
	r.n.reloadMu.Lock()
	defer r.n.reloadMu.Unlock()
	return r.n.server(name) != nil
}

// TestConfigReloadUnderLoad runs requests while reloads turn pulls without a token on and off. Run it with -race:
// every request gets the answer of one of the two files, and the request after the last reload gets the answer of
// the last file.
func TestConfigReloadUnderLoad(t *testing.T) {
	r, path, write := reloadMirror(t, pullWithoutToken)
	demo := r.url("repository", "/npm/npmjs/demo")
	stop := make(chan struct{})
	var wg sync.WaitGroup
	// A failed reload ends the test with the requests still running; they stop before the cleanups run.
	end := sync.OnceFunc(func() { close(stop); wg.Wait() })
	defer end()
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				resp, err := r.client.Get(demo)
				if err != nil {
					t.Errorf("GET: %v", err)
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusUnauthorized {
					t.Errorf("GET = %d", resp.StatusCode)
				}
			}
		})
	}
	for i := range 10 {
		write(map[bool]string{true: "", false: pullWithoutToken}[i%2 == 0])
		mustReload(t, path)
	}
	end()
	r.want(demo, "", http.StatusOK, `"1.0.0"`)
	write("")
	mustReload(t, path)
	r.want(demo, "", http.StatusUnauthorized, "")
	if got := len(reloadEntries(t, r)); got != 11 {
		t.Errorf("%d config.reload entries, want 11", got)
	}
}

func TestConfigReloadPorts(t *testing.T) {
	r, path, write := reloadMirror(t, "")
	r.want(r.url("user", "/livez"), "", http.StatusOK, "")
	me := r.url("user", "/api/v1/me")
	if status, _ := r.get(me, ""); status == http.StatusNotFound {
		t.Fatal("the user API is off")
	}
	// The API of the user port off: the routes of the port are built again.
	write("\n[user]\napi = false\n")
	mustReload(t, path, "--yes")
	r.want(me, "", http.StatusNotFound, "")
	login := r.url("user", "/login")
	r.want(login, "", http.StatusOK, "no account exists yet")
	// The web UI of the user port off: no route of it is left, and the API answers again.
	write("\n[user]\nweb_ui = false\n")
	mustReload(t, path, "--yes")
	r.want(login, "", http.StatusNotFound, "")
	if status, _ := r.get(me, ""); status == http.StatusNotFound {
		t.Error("the user API is off after the reload that turned the web UI off")
	}
	// The user port off, then on again.
	write("\n[user]\nweb_ui = false\napi = false\n")
	mustReload(t, path, "--yes")
	if r.portOpen("user") {
		t.Fatal("the user port is open after the reload turned it off")
	}
	write("")
	mustReload(t, path)
	r.want(r.url("user", "/livez"), "", http.StatusOK, "")
	// A listener that cannot be opened changes nothing.
	repo := r.url("repository", "/livez")
	for _, extra := range []string{"\n[user]\naddresses = [\"192.0.2.1\"]\n",
		"\n[repository]\naddresses = [\"127.0.0.1\", \"192.0.2.1\"]\n"} {
		write(extra)
		code, out, errOut := cli("config", "reload", "--yes", "--config", path)
		if code != exitFail || out != "" || !strings.Contains(errOut, "the old listeners stay open") {
			t.Errorf("reload = %d, %q, %q", code, out, errOut)
		}
		r.want(repo, "", http.StatusOK, "")
		r.want(r.url("user", "/livez"), "", http.StatusOK, "")
	}
	if got := len(reloadEntries(t, r)); got != 4 {
		t.Errorf("%d config.reload entries, want 4", got)
	}
}

func TestConfigReloadTLSNames(t *testing.T) {
	r, path, _ := reloadMirror(t, "")
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(r.n.ca.CertificatePEM())
	addr := strings.TrimPrefix(r.url("repository", ""), "https://")
	dial := func() error {
		c, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: pool, ServerName: "mirror.localhost"})
		if err == nil {
			_ = c.Close()
		}
		return err
	}
	if dial() == nil {
		t.Fatal("the certificate names mirror.localhost before the reload")
	}
	setNames := func(names string) {
		next := strings.Replace(string(text), "[tls]\n", "[tls]\nnames = ["+names+"]\n", 1)
		if err := os.WriteFile(path, []byte(next), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The CA was created for the default names, so it may sign for names below localhost and for nothing else.
	setNames(`"localhost", "mirror.test"`)
	code, out, errOut := cli("config", "reload", "--yes", "--config", path)
	if code != exitFail || out != "" || !strings.Contains(errOut, `"mirror.test" is outside the names this CA`) {
		t.Errorf("reload with a name outside the CA = %d, %q, %q", code, out, errOut)
	}
	setNames(`"localhost", "mirror.localhost"`)
	mustReload(t, path)
	if err := dial(); err != nil {
		t.Errorf("after the reload: %v", err)
	}
}

func TestConfigReloadLog(t *testing.T) {
	r, path, write := reloadMirror(t, "")
	if r.n.log.Enabled(context.Background(), -4) {
		t.Fatal("debug is on before the reload")
	}
	write("\n[log]\nformat = \"json\"\nlevel = \"debug\"\n")
	mustReload(t, path)
	if !r.n.log.Enabled(context.Background(), -4) || !strings.Contains(r.stderr.String(), `"msg":"config reloaded"`) {
		t.Errorf("after the reload:\n%s", r.stderr)
	}
}

func TestConfigReloadLocalAccounts(t *testing.T) {
	r, path, write := reloadMirror(t, "")
	ctx := context.Background()
	ops := auth.LocalActor("ops").From(auth.Origin{Notes: []auth.Note{{Name: "uid", Value: "1000"},
		{Name: "pid", Value: "1"}}})
	if _, err := r.n.accounts.CreateUser(ctx, ops, auth.NewUser{Name: "dev", Role: auth.Developer,
		Password: "correct horse battery staple"}); err != nil {
		t.Fatal(err)
	}
	from := auth.Origin{Port: auth.UserPort, Address: netip.MustParseAddr("192.0.2.1")}
	_, id, err := r.n.accounts.Login(ctx, from, "dev", "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	write("\n[auth]\nlocal_accounts = false\n")
	mustReload(t, path, "--yes")
	if _, err := r.n.accounts.CheckSession(ctx, from, id.Reveal()); err == nil {
		t.Error("the session of a local account works after local_accounts went off")
	}
	if got := auditEntries(t, r, audit.SessionEnd); len(got) != 1 || got[0].Actor != audit.System.String() {
		t.Errorf("session.end entries = %+v", got)
	}
}
