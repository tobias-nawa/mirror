// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"strings"
	"testing"
)

func TestSecretLike(t *testing.T) {
	for s, want := range map[string]bool{
		"0123456789abcdef":            false,
		strings.Repeat("a", 31):       false,
		strings.Repeat("A", 32):       true,
		"x" + strings.Repeat("9", 64): true,
		"MIRROR_Pull_x":               true,
		"mirror_api_\xff":             true,
		"create":                      false,
	} {
		if got := secretLike(s); got != want {
			t.Errorf("secretLike(%q) = %v, want %v", s, got, want)
		}
	}
	if got := echoArg("a\x1bb"); got != "a?b" {
		t.Errorf("echoArg = %q", got)
	}
}

// TestNoEcho runs commands that mirror refuses with a token, the secret of a token, or a bad switch value in an
// argument, and checks that the message never repeats it.
func TestNoEcho(t *testing.T) {
	tok := fakeToken("pull")
	secret := tok[len(tok)-64:]
	for _, c := range []struct {
		args  []string
		code  int
		value string
	}{
		{[]string{tok}, exitUsage, tok},
		{[]string{"config", tok}, exitUsage, tok},
		{[]string{"token", tok}, exitUsage, tok},
		{[]string{"token", secret}, exitUsage, secret},
		{[]string{"token", "revoke", "--yes", secret, "--config", "unused.toml"}, exitFail, secret},
		{[]string{"token", "revoke", "--" + tok}, exitFail, tok},
		{[]string{"token", "create", "--json=" + secret}, exitFail, secret},
		{[]string{"token", "revoke", "--yes=maybe", "0123456789abcdef"}, exitUsage, "maybe"},
		{[]string{"token", "list", "--json=perhaps"}, exitUsage, "perhaps"},
		{[]string{"token", "revoke", "--", "--yes=maybe", "0123456789abcdef"}, exitUsage, "maybe"},
	} {
		code, out, errOut := cli(c.args...)
		if code != c.code || strings.Contains(out+errOut, c.value) || strings.Contains(errOut, secret) {
			t.Errorf("%.40q = %d, stdout %q, stderr %q", c.args, code, out, errOut)
		}
	}
	if err := checkTokenID(secret); err == nil || strings.Contains(err.Message, secret) {
		t.Errorf("checkTokenID of a secret: %v", err)
	}
}
