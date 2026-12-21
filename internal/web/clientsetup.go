// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package web

import (
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// The rows of mirrors-list and the page client-setup are the same on both ports (docs/screens/mirrors-list.md,
// docs/screens/client-setup.md). The page changes nothing: it reads the mirrors and the setup of one, each for the
// person of the request.

// MirrorFacts is a mirror as the core reads it, in plain values: the effective cooldown as the config file writes
// it ("3d", or "" for a type without one), the dry run, and the state of the last fetch from the upstream.
type MirrorFacts struct {
	Name, Type, Upstream, Cooldown string
	DryRun                         bool
	// DryRunUntil and Since are times of the core in RFC 3339, or "".
	DryRunUntil, UpstreamState, Since string
}

// The states of a row of mirrors-list.
const (
	rowOK        = "ok"
	rowNoRequest = "no-request"
	rowDryRun    = "dry-run"
	rowDown      = "down"
)

// MirrorRow is a mirror as mirrors-list shows it.
type MirrorRow struct {
	Name, Type, Upstream string
	// Cooldown is the value of the core; CooldownDays is set when it is a whole number of days.
	Cooldown, CooldownDays string
	// State is ok, no-request, dry-run, or down; Until is the end of a dry run as a date, DownMinutes the minutes
	// since the first failed fetch.
	State, Until, DownMinutes string
}

// NewMirrorRow returns the row of m at the time now. A failed upstream comes before a dry run: it is the state that
// needs an action.
func NewMirrorRow(m MirrorFacts, now time.Time) MirrorRow {
	row := MirrorRow{Name: m.Name, Type: m.Type, Upstream: m.Upstream, Cooldown: m.Cooldown, State: rowOK}
	if n, ok := strings.CutSuffix(m.Cooldown, "d"); ok {
		if _, err := strconv.Atoi(n); err == nil {
			row.CooldownDays = n
		}
	}
	switch {
	case m.UpstreamState == "upstream-unavailable":
		row.State = rowDown
		if since, err := time.Parse(time.RFC3339Nano, m.Since); err == nil {
			row.DownMinutes = strconv.FormatInt(int64(max(now.Sub(since), 0)/time.Minute), 10)
		}
	case m.DryRun:
		row.State = rowDryRun
		if until, err := time.Parse(time.RFC3339Nano, m.DryRunUntil); err == nil {
			row.Until = until.UTC().Format(time.DateOnly)
		}
	case m.UpstreamState == "no-request":
		row.State = rowNoRequest
	}
	return row
}

// Host returns the host of an upstream address for a list, or the address itself when it has none.
func Host(address string) string {
	if u, err := url.Parse(address); err == nil && u.Host != "" {
		return u.Host
	}
	return address
}

// SetupSnippet is the text of one file of a package client, built by the core for its format.
type SetupSnippet struct {
	Client, File, Content string
}

// SetupView is the client setup of one mirror.
type SetupView struct {
	Mirror, Type, Address string
	PullWithoutToken      bool
	// CANeeded is set when the client trusts the CA of mirror; Fingerprint is its SHA-256 in hex.
	CANeeded    bool
	Fingerprint string
	Snippets    []SetupSnippet
}

// ClientSetupCore is what client-setup needs from the core, each call for the person of the request.
type ClientSetupCore struct {
	// Mirrors returns the mirrors the person may see, sorted by name: the name as Value, the type as Label.
	Mirrors func(r *http.Request) ([]Choice, error)
	Setup   func(r *http.Request, mirror string) (SetupView, error)
	// CA returns the CA certificate in PEM.
	CA func(r *http.Request) ([]byte, error)
	// CreateToken reports whether the person may hold a pull token; AddMirror whether the person may add a mirror.
	CreateToken, AddMirror func(r *http.Request) bool
	// Refusal returns the status code and the message of an error of the core.
	Refusal func(err error) (int, string)
}

// clientSetupPage is the content of client-setup.
type clientSetupPage struct {
	Mirrors                []Choice
	Chosen                 string
	Setup                  *SetupView
	CreateToken, AddMirror bool
	// PlainHTTP is set for an address in plain HTTP; Loopback names the host of an address that only this machine
	// reaches.
	PlainHTTP bool
	Loopback  string
}

// The paths of the client setup and of the CA certificate.
const (
	ClientSetupPath = "/client-setup"
	CAPath          = "/ca.crt"
)

// ClientSetup registers client-setup and the download of the CA certificate on mux, behind the session check.
func (s *Site) ClientSetup(mux *http.ServeMux, core ClientSetupCore) {
	p := setupPages{s: s, core: core}
	mux.Handle("GET "+ClientSetupPath, s.Require(http.HandlerFunc(p.page)))
	mux.Handle("GET "+CAPath, s.Require(http.HandlerFunc(p.ca)))
}

type setupPages struct {
	s    *Site
	core ClientSetupCore
}

// page shows the setup of the mirror of the query, or of the first mirror.
func (p setupPages) page(w http.ResponseWriter, r *http.Request) {
	mirrors, err := p.core.Mirrors(r)
	if err != nil {
		p.refused(w, r, err)
		return
	}
	data := clientSetupPage{Mirrors: mirrors, Chosen: r.URL.Query().Get("mirror"),
		CreateToken: p.core.CreateToken(r), AddMirror: p.core.AddMirror(r)}
	if data.Chosen == "" && len(mirrors) > 0 {
		data.Chosen = mirrors[0].Value
	}
	if data.Chosen != "" {
		setup, err := p.core.Setup(r, data.Chosen)
		if err != nil {
			p.refused(w, r, err)
			return
		}
		data.Setup = &setup
		data.PlainHTTP, data.Loopback = addressWarnings(setup.Address)
	}
	p.s.Render(w, r, "client-setup", 0, data)
}

// addressWarnings returns whether address is plain HTTP and the host of an address on loopback
// (docs/screens/client-setup.md, "Errors").
func addressWarnings(address string) (plain bool, loopback string) {
	u, err := url.Parse(address)
	if err != nil {
		return false, ""
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		(ip != nil && ip.IsLoopback()) {
		loopback = host
	}
	return u.Scheme == "http", loopback
}

// ca sends the CA certificate as a file to save; the CA key never leaves the host.
func (p setupPages) ca(w http.ResponseWriter, r *http.Request) {
	pem, err := p.core.CA(r)
	if err != nil {
		p.refused(w, r, err)
		return
	}
	h := w.Header()
	SetHeaders(h)
	h.Set("Content-Type", "application/x-pem-file")
	h.Set("Content-Disposition", `attachment; filename="ca.crt"`)
	h.Set("Cache-Control", "no-cache")
	_, _ = w.Write(pem)
}

// refused writes the notice of a read that failed, with the reason of the core.
func (p setupPages) refused(w http.ResponseWriter, r *http.Request, err error) {
	status, detail := p.core.Refusal(err)
	p.s.Notice(w, r, status, Message{Key: "common.cannot-read", Args: []string{"reason", detail}}, "/")
}
