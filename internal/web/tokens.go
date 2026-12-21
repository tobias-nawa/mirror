// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package web

import (
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The token pages of docs/screens/tokens.md are the same on both ports: the user web UI shows the own tokens, the
// admin web UI also the machine tokens and the tokens of other users. Every change is one call of the core, which
// checks the role of the person again.

// TokenRow is a token as a list shows it, never its value.
type TokenRow struct {
	ID, Name, Owner, Kind string
	// Scope holds the mirrors of a pull token, empty for every mirror, or the scopes of an API token.
	Scope                        []string
	Created, Expires, GraceUntil time.Time
	State                        string
	// Rotate and Revoke are the buttons of the row; ExpiresIn is set for a machine token that expires within 14
	// days (the alert token-expiring).
	Rotate, Revoke bool
	ExpiresIn      time.Duration
}

// TokenLists are the sections of the token page. Machine and Users are shown on the admin web UI to a person who
// may read every token.
type TokenLists struct {
	Own                         []TokenRow
	Machine, Users              []TokenRow
	ShowMachine, ShowUsers      bool
	UserFilter, StateFilter     string
	FilterUsers                 []Choice
	FilterStates                []string
	CreateMachine, CreatePerson bool
}

// Choice is one entry of a list to choose from: the value the form sends, and the text the list shows.
type Choice struct {
	Value, Label string
}

// TokenForm is what the form of a new token offers.
type TokenForm struct {
	Pull          bool
	Scopes        []string
	Mirrors       []string
	Lifetime, Max time.Duration
}

// TokenInput is the form of a new token as the person sent it.
type TokenInput struct {
	Machine bool
	Name    string
	Kind    string
	// Named is set when the token is limited to Mirrors.
	Named           bool
	Mirrors, Scopes []string
	Lifetime        time.Duration
	// Days is the lifetime field as sent, for a form shown again.
	Days string
}

// IssuedToken is a new token, its value shown once. OldWorksUntil is set after a rotation.
type IssuedToken struct {
	Value, ID, Name, Kind string
	Scope                 []string
	Expires               time.Time
	OldWorksUntil         time.Time
}

// TokenCore is what the token pages need from the core, each call for the person of the request.
type TokenCore struct {
	Lists  func(r *http.Request) (TokenLists, error)
	Form   func(r *http.Request, machine bool) TokenForm
	Create func(r *http.Request, in TokenInput) (IssuedToken, error)
	Rotate func(r *http.Request, id string) (IssuedToken, error)
	Revoke func(r *http.Request, id string) error
	// Refusal returns the status code and the message of an error of the core.
	Refusal func(err error) (int, string)
}

// tokenFormPage is the content of the form of a new token.
type tokenFormPage struct {
	Form    TokenForm
	In      TokenInput
	Refused []Message
}

// TokensPath is the path of the token page.
const TokensPath = "/tokens"

// Tokens registers the token pages on mux, behind the session check.
func (s *Site) Tokens(mux *http.ServeMux, core TokenCore) {
	p := tokenPages{s: s, core: core}
	mux.Handle("GET "+TokensPath, s.Require(http.HandlerFunc(p.list)))
	mux.Handle("GET "+TokensPath+"/new", s.Require(http.HandlerFunc(p.form)))
	mux.Handle("POST "+TokensPath, s.Require(http.HandlerFunc(p.create)))
	mux.Handle("GET "+TokensPath+"/{id}/revoke", s.Require(http.HandlerFunc(p.confirm)))
	mux.Handle("POST "+TokensPath+"/{id}/revoke", s.Require(http.HandlerFunc(p.revoke)))
	mux.Handle("POST "+TokensPath+"/{id}/rotate", s.Require(http.HandlerFunc(p.rotate)))
}

type tokenPages struct {
	s    *Site
	core TokenCore
}

func (p tokenPages) list(w http.ResponseWriter, r *http.Request) {
	lists, err := p.core.Lists(r)
	if err != nil {
		p.refused(w, r, "common.cannot-read", err)
		return
	}
	p.s.Render(w, r, "tokens", 0, lists)
}

func (p tokenPages) form(w http.ResponseWriter, r *http.Request) {
	machine := r.URL.Query().Get("machine") == "1"
	f := p.core.Form(r, machine)
	in := TokenInput{Machine: machine, Kind: "api", Days: days(f.Lifetime)}
	if f.Pull {
		in.Kind = "pull"
	}
	p.s.Render(w, r, "token-new", 0, tokenFormPage{Form: f, In: in})
}

func (p tokenPages) create(w http.ResponseWriter, r *http.Request) {
	if !ReadForm(w, r) {
		Plain(w, http.StatusBadRequest, "the form cannot be read")
		return
	}
	in := readTokenInput(r)
	f := p.core.Form(r, in.Machine)
	var refused []Message
	n, err := strconv.Atoi(in.Days)
	most := maxDays(f.Max)
	switch {
	case err != nil || n < 1:
		refused = append(refused, Message{Key: "tokens.days-invalid"})
	case n > most:
		// Refused before the multiplication: a count of days past the most would overflow the duration.
		refused = append(refused, Message{Key: "tokens.days-over", Args: []string{"max", strconv.Itoa(most)}})
	default:
		in.Lifetime = time.Duration(n) * 24 * time.Hour
		issued, err := p.core.Create(r, in)
		if err == nil {
			p.s.Render(w, r, "token-shown", 0, issued)
			return
		}
		status, detail := p.core.Refusal(err)
		p.s.Render(w, r, "token-new", status, tokenFormPage{Form: f, In: in,
			Refused: []Message{{Key: "tokens.not-created", Args: []string{"reason", detail}}}})
		return
	}
	p.s.Render(w, r, "token-new", http.StatusBadRequest, tokenFormPage{Form: f, In: in, Refused: refused})
}

// readTokenInput reads the form of a new token. A list of mirrors is kept only with named, and only the values of
// the field of the kind that was chosen.
func readTokenInput(r *http.Request) TokenInput {
	f := r.PostForm
	in := TokenInput{Machine: f.Get("machine") == "1", Name: strings.TrimSpace(f.Get("name")), Kind: f.Get("kind"),
		Named: f.Get("mirrors") == "named", Days: strings.TrimSpace(f.Get("days"))}
	switch in.Kind {
	case "pull":
		if in.Named {
			in.Mirrors = f["mirror"]
		}
	case "api":
		in.Scopes = f["scope"]
	}
	return in
}

func (p tokenPages) confirm(w http.ResponseWriter, r *http.Request) {
	lists, err := p.core.Lists(r)
	if err != nil {
		p.refused(w, r, "common.cannot-read", err)
		return
	}
	id := r.PathValue("id")
	for _, row := range slices.Concat(lists.Own, lists.Machine, lists.Users) {
		if row.ID == id && row.Revoke {
			p.s.Render(w, r, "token-revoke", 0, row)
			return
		}
	}
	p.s.Notice(w, r, http.StatusNotFound, Message{Key: "tokens.no-such-token"}, TokensPath)
}

func (p tokenPages) revoke(w http.ResponseWriter, r *http.Request) {
	if err := p.core.Revoke(r, r.PathValue("id")); err != nil {
		p.refused(w, r, "tokens.not-revoked", err)
		return
	}
	SeeOther(w, TokensPath)
}

func (p tokenPages) rotate(w http.ResponseWriter, r *http.Request) {
	issued, err := p.core.Rotate(r, r.PathValue("id"))
	if err != nil {
		p.refused(w, r, "tokens.not-rotated", err)
		return
	}
	p.s.Render(w, r, "token-shown", 0, issued)
}

// refused writes the notice of a refused call: the key names the action, the reason comes from the core.
func (p tokenPages) refused(w http.ResponseWriter, r *http.Request, key string, err error) {
	status, detail := p.core.Refusal(err)
	p.s.Notice(w, r, status, Message{Key: key, Args: []string{"reason", detail}}, TokensPath)
}

// days writes a lifetime as whole days, for the field of the form.
// maxDays is the most days a form accepts: auth.token_max_expiry, or without it the most a duration holds.
func maxDays(most time.Duration) int {
	if most <= 0 {
		most = math.MaxInt64
	}
	return int(most / (24 * time.Hour))
}

func days(d time.Duration) string { return strconv.FormatInt(int64(d/(24*time.Hour)), 10) }
