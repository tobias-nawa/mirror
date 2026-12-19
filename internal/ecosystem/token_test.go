// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package ecosystem

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// A Token that ends up in a log line or an error by mistake prints nothing of its value.
func TestTokenRedacted(t *testing.T) {
	const secret = "mirror_pull_1_supersecret"
	tok := NewToken(secret)
	s := struct{ T Token }{tok}
	var out []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%10s"} {
		out = append(out, fmt.Sprintf(verb, tok), fmt.Sprintf(verb, s), fmt.Sprintf(verb, &s))
	}
	out = append(out, tok.String(), tok.GoString(), fmt.Sprint(tok), fmt.Sprintln(tok))
	j, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, string(j))
	txt, err := tok.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, string(txt))
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("x", "token", tok, "s", s)
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "token", tok, "s", s)
	out = append(out, buf.String())
	for _, o := range out {
		if strings.Contains(o, "supersecret") || strings.Contains(o, "73757065") {
			t.Fatalf("secret in %q", o)
		}
	}
	if !strings.Contains(string(j), redacted) || !strings.Contains(buf.String(), redacted) {
		t.Fatalf("no redacted marker: %s %s", j, buf.String())
	}
}

// fmt and slog do not call the methods of a value in an unexported field; they print its fields.
func TestTokenInUnexportedField(t *testing.T) {
	type call struct {
		mirror string
		tok    Token
	}
	type outer struct {
		c   call
		ptr *call
	}
	c := call{"main", NewToken("mirror_pull_1_supersecret")}
	o := outer{c, &c}
	var out []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		out = append(out, fmt.Sprintf(verb, c), fmt.Sprintf(verb, &c), fmt.Sprintf(verb, o))
	}
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("x", "call", c, "outer", o, "ptr", &c)
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "call", c, "outer", o, "ptr", &c)
	out = append(out, buf.String())
	for _, s := range out {
		if strings.Contains(s, "supersecret") || strings.Contains(s, "73757065") {
			t.Fatalf("secret in %q", s)
		}
	}
}

func TestTokenEmpty(t *testing.T) {
	var tok Token
	if !tok.Empty() || tok.String() != "" || fmt.Sprint(tok) != "" {
		t.Fatalf("empty token prints %q", tok.String())
	}
	if NewToken("x").Empty() {
		t.Fatal("token with a value is empty")
	}
}
