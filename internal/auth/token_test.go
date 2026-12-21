// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"testing/iotest"
)

func TestNewToken(t *testing.T) {
	t.Parallel()
	for _, kind := range []TokenKind{PullToken, APIToken} {
		id, secret, sum, err := newToken(rand.Reader, kind)
		if err != nil {
			t.Fatal(err)
		}
		raw := secret.Reveal()
		pt, ok := parseToken(raw)
		if !ok || pt.kind != kind || pt.id != id || sha256.Sum256([]byte(pt.secret)) != sum {
			t.Errorf("token %s does not parse back: %+v, %v", kind, pt, ok)
		}
		if !strings.HasPrefix(raw, "mirror_"+string(kind)+"_"+id+"_") || len(pt.secret) != 64 {
			t.Errorf("token %s has the form %q", kind, raw)
		}
	}
	a, _, _, _ := newToken(rand.Reader, APIToken)
	b, _, _, _ := newToken(rand.Reader, APIToken)
	if a == b {
		t.Error("two tokens have one id")
	}
	if _, _, _, err := newToken(iotest.ErrReader(errors.New("no entropy")), APIToken); err == nil {
		t.Error("a token without random bytes")
	}
}

func TestParseToken(t *testing.T) {
	t.Parallel()
	id := "0123456789abcdef"
	secret := strings.Repeat("ab", 32)
	good := "mirror_api_" + id + "_" + secret
	if !LooksLikeToken(good) || !LooksLikeToken("mirror_pull_"+id+"_"+secret) {
		t.Fatal("a good token is refused")
	}
	for _, bad := range []string{
		"",
		"Bearer " + good,
		good + "\n",
		" " + good,
		strings.Replace(good, "mirror_", "Mirror_", 1),
		strings.Replace(good, "_api_", "_ssh_", 1),
		strings.Replace(good, "_api_", "_API_", 1),
		strings.Replace(good, id, strings.ToUpper(id), 1),
		strings.Replace(good, id, id[:15], 1),
		strings.Replace(good, id, id+"0", 1),
		strings.Replace(good, secret, strings.ToUpper(secret), 1),
		strings.Replace(good, secret, secret[:63], 1),
		strings.Replace(good, secret, secret+"a", 1),
		strings.Replace(good, secret, "g"+secret[1:], 1),
		strings.Replace(good, "_"+secret, secret, 1),
		"mirror_api",
		"mirror_api_" + id,
		good + strings.Repeat("a", 4096),
	} {
		if LooksLikeToken(bad) {
			t.Errorf("parseToken accepted %q", bad)
		}
	}
}

func TestSecretRedacted(t *testing.T) {
	t.Parallel()
	s := Secret{v: "mirror_api_0123456789abcdef_" + strings.Repeat("ab", 32)}
	var logged bytes.Buffer
	slog.New(slog.NewTextHandler(&logged, nil)).Info("x", "s", s)
	j, err := json.Marshal(struct{ S Secret }{s})
	if err != nil {
		t.Fatal(err)
	}
	text, _ := s.MarshalText()
	issued := IssuedToken{ID: "0123456789abcdef", Secret: s}
	for _, out := range []string{fmt.Sprint(s), fmt.Sprintf("%#v %x %q %s %v", s, s, s, s, s), s.String(),
		s.GoString(), string(j), string(text), logged.String(), fmt.Sprintf("%+v", issued)} {
		if strings.Contains(out, "abab") {
			t.Errorf("printed the secret: %s", out)
		}
	}
}

func FuzzParseToken(f *testing.F) {
	f.Add("mirror_api_0123456789abcdef_" + strings.Repeat("ab", 32))
	f.Add("mirror_pull_0123456789abcdef_" + strings.Repeat("0", 64))
	f.Add("mirror_api__")
	f.Add("mirror_")
	f.Fuzz(func(t *testing.T, s string) {
		pt, ok := parseToken(s)
		if !ok {
			return
		}
		back := tokenPrefix + string(pt.kind) + "_" + pt.id + "_" + pt.secret
		if back != s || len(pt.id) != 2*idBytes || len(pt.secret) != 2*secretBytes {
			t.Fatalf("parseToken(%q) = %+v; the parts do not spell the input", s, pt)
		}
	})
}
