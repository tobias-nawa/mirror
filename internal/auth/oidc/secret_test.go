// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// TestSecretNeverPrints prints a secret, a login, and a token response in every common way.
func TestSecretNeverPrints(t *testing.T) {
	const value = "s3cr3t-value"
	s := NewSecret(value)
	login := Login{State: s, Nonce: s, Verifier: s}
	tr := &TokenResponse{IDToken: s, AccessToken: s}
	var outs []string
	for _, v := range []any{s, login, tr, &login} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
			outs = append(outs, fmt.Sprintf(verb, v))
		}
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		outs = append(outs, string(b))
		var buf bytes.Buffer
		slog.New(slog.NewTextHandler(&buf, nil)).Info("x", "v", v)
		slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "v", v)
		outs = append(outs, buf.String())
	}
	text, err := s.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	outs = append(outs, s.String(), s.GoString(), string(text))
	for _, out := range outs {
		if strings.Contains(out, value) || strings.Contains(out, fmt.Sprintf("%x", value)) {
			t.Fatalf("secret printed: %s", out)
		}
	}
	if s.Reveal() != value || s.IsZero() || !(Secret{}).IsZero() {
		t.Fatal("Reveal or IsZero is wrong")
	}
}
