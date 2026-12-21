// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package web

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestNewMirrorRow(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name string
		in   MirrorFacts
		want MirrorRow
	}{
		{"ok", MirrorFacts{Name: "go-main", Cooldown: "3d", UpstreamState: "ok"},
			MirrorRow{Name: "go-main", Cooldown: "3d", CooldownDays: "3", State: rowOK}},
		{"hours", MirrorFacts{Cooldown: "12h", UpstreamState: "no-request"},
			MirrorRow{Cooldown: "12h", State: rowNoRequest}},
		{"not a number of days", MirrorFacts{Cooldown: "xd"}, MirrorRow{Cooldown: "xd", State: rowOK}},
		{"dry run until", MirrorFacts{DryRun: true, DryRunUntil: "2026-12-31T00:00:00Z"},
			MirrorRow{State: rowDryRun, Until: "2026-12-31"}},
		{"dry run", MirrorFacts{DryRun: true}, MirrorRow{State: rowDryRun}},
		{"down", MirrorFacts{DryRun: true, UpstreamState: "upstream-unavailable", Since: "2026-12-18T11:48:00Z"},
			MirrorRow{State: rowDown, DownMinutes: "12"}},
		{"down later than now", MirrorFacts{UpstreamState: "upstream-unavailable", Since: "2026-12-18T13:00:00Z"},
			MirrorRow{State: rowDown, DownMinutes: "0"}},
		{"down without a time", MirrorFacts{UpstreamState: "upstream-unavailable"}, MirrorRow{State: rowDown}},
	} {
		if got := NewMirrorRow(c.in, now); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
	if Host("https://registry.npmjs.org/") != "registry.npmjs.org" || Host("%zz") != "%zz" {
		t.Error("Host")
	}
}

func TestAddressWarnings(t *testing.T) {
	for address, want := range map[string]struct {
		plain    bool
		loopback string
	}{
		"https://mirror.example.org:6477/npm/npm-main/": {},
		"http://mirror.example.org/npm/npm-main/":       {plain: true},
		"https://localhost:6477/go/go-main/":            {loopback: "localhost"},
		"https://[::1]:6477/go/go-main/":                {loopback: "::1"},
		"https://a.localhost/go/go-main/":               {loopback: "a.localhost"},
		"http://127.0.0.1/":                             {plain: true, loopback: "127.0.0.1"},
		"%zz":                                           {},
	} {
		if plain, loopback := addressWarnings(address); plain != want.plain || loopback != want.loopback {
			t.Errorf("%s: %v %q", address, plain, loopback)
		}
	}
}

// setupCore returns a core of client-setup with two mirrors; the mirror "gone" does not exist.
func setupCore(create, add bool) ClientSetupCore {
	return ClientSetupCore{
		Mirrors: func(*http.Request) ([]Choice, error) {
			return []Choice{{Value: "npm-main", Label: "npm"}, {Value: "go-<b>", Label: "go"}}, nil
		},
		Setup: func(_ *http.Request, mirror string) (SetupView, error) {
			switch mirror {
			case "gone":
				return SetupView{}, errRefused
			case "go-<b>":
				return SetupView{Mirror: mirror, Type: "go", Address: "http://localhost/go/go-<b>/",
					PullWithoutToken: true, Snippets: []SetupSnippet{{Client: "go", File: "shell",
						Content: "go env -w 'GOPROXY=http://localhost/go/go-<b>'"}}}, nil
			}
			return SetupView{Mirror: mirror, Type: "npm", Address: "https://mirror.example.org:6477/npm/npm-main/",
				CANeeded: true, Fingerprint: "e3b0c442", Snippets: []SetupSnippet{{Client: "npm", File: ".npmrc",
					Content: "registry=https://mirror.example.org:6477/npm/npm-main/\ncafile=<path of ca.crt>"}}}, nil
		},
		CA:          func(*http.Request) ([]byte, error) { return []byte("-----BEGIN CERTIFICATE-----\n"), nil },
		CreateToken: func(*http.Request) bool { return create },
		AddMirror:   func(*http.Request) bool { return add },
		Refusal:     refusal,
	}
}

func setupSite(t *testing.T, core ClientSetupCore) http.Handler {
	t.Helper()
	e := &siteEnv{state: LoginState{SetupDone: true}, viewer: &Viewer{Name: "carol", Role: "developer"}}
	s := e.site(t, false)
	mux := http.NewServeMux()
	s.ClientSetup(mux, core)
	return s.Handler(mux)
}

func TestClientSetupPage(t *testing.T) {
	h := setupSite(t, setupCore(true, false))
	for _, c := range []tokenCase{
		{"the first mirror", "/client-setup", nil, http.StatusOK, []string{`value="npm-main" selected`,
			"<code>https://mirror.example.org:6477/npm/npm-main/</code>", "en:client-setup.pull-token",
			`href="/tokens/new"`, "<code>e3b0c442</code>", `href="/ca.crt" download`,
			"cafile=&lt;path of ca.crt&gt;", "<pre><code>"}},
		{"a mirror without a token on loopback", "/client-setup?mirror=go-%3Cb%3E", nil, http.StatusOK,
			[]string{`value="go-&lt;b&gt;" selected`, "en:client-setup.token-none", "en:client-setup.ca-operator",
				"en:client-setup.plain-http", "en:client-setup.loopback host=<bdi>localhost</bdi>",
				"GOPROXY=http://localhost/go/go-&lt;b&gt;"}},
		{"a mirror that does not exist", "/client-setup?mirror=gone", nil, http.StatusConflict,
			[]string{"reason=<bdi>refused &lt;by&gt; the core</bdi>"}},
	} {
		c.run(t, h)
	}
	w := get(h, "/client-setup")
	if strings.Contains(w.Body.String(), "<b>") || strings.Contains(w.Body.String(), "client-setup.plain-http") {
		t.Errorf("an unescaped value or a warning of another mirror:\n%s", w.Body)
	}
	reader := setupSite(t, setupCore(false, false))
	if w := get(reader, "/client-setup"); !strings.Contains(w.Body.String(), "en:client-setup.pull-token-role") ||
		strings.Contains(w.Body.String(), "/tokens/new") {
		t.Errorf("the page of a reader:\n%s", w.Body)
	}
}

func TestClientSetupEmptyAndRefused(t *testing.T) {
	core := setupCore(true, true)
	core.Mirrors = func(*http.Request) ([]Choice, error) { return nil, nil }
	tokenCase{"no mirror", "/client-setup", nil, http.StatusOK,
		[]string{"en:client-setup.no-mirrors", `href="/mirrors/new"`}}.run(t, setupSite(t, core))
	core.Mirrors = func(*http.Request) ([]Choice, error) { return nil, errRefused }
	core.CA = func(*http.Request) ([]byte, error) { return nil, errRefused }
	h := setupSite(t, core)
	tokenCase{"the mirrors cannot be read", "/client-setup", nil, http.StatusConflict,
		[]string{"en:common.cannot-read"}}.run(t, h)
	tokenCase{"no CA", "/ca.crt", nil, http.StatusConflict, []string{"en:common.cannot-read"}}.run(t, h)
}

func TestCADownload(t *testing.T) {
	w := get(setupSite(t, setupCore(true, false)), "/ca.crt")
	h := w.Header()
	if w.Code != http.StatusOK || h.Get("Content-Type") != "application/x-pem-file" ||
		h.Get("Content-Disposition") != `attachment; filename="ca.crt"` || h.Get("Content-Security-Policy") != CSP ||
		!strings.HasPrefix(w.Body.String(), "-----BEGIN CERTIFICATE-----") {
		t.Errorf("ca.crt: %d %v %q", w.Code, h, w.Body)
	}
}
