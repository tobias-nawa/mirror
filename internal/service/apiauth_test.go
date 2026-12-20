// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestBearerOrBasic(t *testing.T) {
	for name, c := range map[string]struct {
		in            []string
		want          string
		present, okay bool
	}{
		"none":            {nil, "", false, false},
		"bearer":          {[]string{"Bearer abc-._~+/=="}, "abc-._~+/==", true, true},
		"lower case":      {[]string{"bearer abc"}, "abc", true, true},
		"padding only":    {[]string{"Bearer =="}, "==", true, false},
		"bad character":   {[]string{"Bearer a!b"}, "a!b", true, false},
		"empty bearer":    {[]string{"Bearer "}, "", true, false},
		"no scheme":       {[]string{"abc"}, "", true, false},
		"other scheme":    {[]string{"Token abc"}, "", true, false},
		"two headers":     {[]string{"Bearer a", "Bearer b"}, "", true, false},
		"basic":           {[]string{"Basic " + b64("u:p:q")}, "p:q", true, true},
		"basic no colon":  {[]string{"Basic " + b64("up")}, "", true, false},
		"basic empty":     {[]string{"Basic " + b64("u:")}, "", true, false},
		"basic control":   {[]string{"Basic " + b64("u\x01:p")}, "", true, false},
		"basic delete":    {[]string{"Basic " + b64("u:p\x7f")}, "", true, false},
		"basic not b64":   {[]string{"Basic !!"}, "", true, false},
		"trailing spaces": {[]string{"Bearer abc  "}, "abc", true, true},
	} {
		got, present, ok := bearerOrBasic(c.in)
		if present != c.present || ok != c.okay || (ok && got != c.want) {
			t.Errorf("%s: %q %v %v", name, got, present, ok)
		}
	}
}

// FuzzBearerOrBasic reads any header without a panic, and a token it accepts has no space or control character.
func FuzzBearerOrBasic(f *testing.F) {
	for _, s := range []string{"Bearer abc", "Basic " + b64("u:p"), "bearer  x==", "Basic", "Bearer a b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, h string) {
		tok, _, ok := bearerOrBasic([]string{h})
		if ok && (tok == "" || strings.ContainsFunc(tok, func(r rune) bool { return r < 0x20 || r == 0x7f })) {
			t.Errorf("%q gave the token %q", h, tok)
		}
	})
}

func TestHasSessionCookie(t *testing.T) {
	for _, n := range sessionCookies {
		if !hasSessionCookie([]string{"a", n}) {
			t.Errorf("%s is not seen", n)
		}
	}
	if hasSessionCookie([]string{"mirror_other", "__Host-mirror"}) {
		t.Error("another cookie counts as a session")
	}
}

func TestProblems(t *testing.T) {
	codes := ProblemCodes()
	if len(codes) != 32 {
		t.Errorf("%d codes, want the 32 of docs/concepts/08-api.md", len(codes))
	}
	for _, c := range codes {
		p := NewProblem(c, "d")
		if p.Status() < 400 || p.Title() == "" || !strings.HasSuffix(p.Type(), "#"+c) || p.Error() != c+": d" {
			t.Errorf("%s: %d %q %q", c, p.Status(), p.Title(), p.Type())
		}
	}
	unknown := NewProblem("made-up", "d")
	if unknown.Status() != http.StatusInternalServerError || unknown.Title() == "" ||
		!strings.HasSuffix(unknown.Type(), "#internal") {
		t.Errorf("an unknown code: %d %q %q", unknown.Status(), unknown.Title(), unknown.Type())
	}
	p := &Problem{Code: ProblemInvalidRequest}
	for i := range 150 {
		p.Errors = append(p.Errors, FieldError{Pointer: fmt.Sprint(i)})
	}
	if len(p.FieldErrors()) != 100 {
		t.Errorf("%d field errors, want 100", len(p.FieldErrors()))
	}
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"problem":      {fmt.Errorf("wrapped: %w", NewProblem(ProblemNotFound, "x")), ProblemNotFound},
		"unknown code": {unknown, ProblemInternal},
		"deadline":     {context.DeadlineExceeded, ProblemUnavailable},
		"other":        {errors.New("x"), ProblemInternal},
	} {
		if got := AsProblem(c.err).Code; got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}
