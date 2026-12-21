// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"slices"
	"strings"
	"testing"
)

func TestSecretLike(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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

// TestNoFlagEcho gives every command an argument that starts with "-" and looks like a session secret, a pull
// token, an API token, or the secret of a token, alone and as the value of a switch. The flag package would repeat
// it in "flag provided but not defined: -<argument>" (issue #271); no message may hold it.
func TestNoFlagEcho(t *testing.T) {
	t.Parallel()
	values := []string{
		"-Zm9vYmFyLXNlc3Npb24tc2VjcmV0LWZvci10ZXN0cw", // a session secret, base64url
		"-" + fakeToken("pull"),
		"--" + fakeToken("api"),
		"-" + strings.Repeat("9f", 32), // the secret of a token
	}
	commands := [][]string{{"serve"}, {"status"}, {"config", "init"}, {"config", "check"}, {"config", "show"},
		{"config", "reload"}, {"token", "create"}, {"token", "list"}, {"token", "rotate"}, {"token", "revoke"},
		{"audit", "export"}, {"session", "list"}, {"session", "end"}}
	for _, cmd := range commands {
		for _, v := range values {
			for _, arg := range []string{v, "--json=" + v} {
				code, out, errOut := cli(append(slices.Clone(cmd), arg)...)
				if code == exitOK || strings.Contains(out+errOut, v[1:]) {
					t.Errorf("%v with %.12q: %d, stdout %q, stderr %q", cmd, arg, code, out, errOut)
				}
			}
		}
	}
}

// TestFlagHelp: -h still prints the flags of a command, and a wrong flag says how to see them.
func TestFlagHelp(t *testing.T) {
	t.Parallel()
	code, _, errOut := cli("config", "check", "-h")
	if code != exitOK || !strings.Contains(errOut, "Usage of mirror config check:") ||
		!strings.Contains(errOut, "-skip-secrets") {
		t.Errorf("-h: %d %q", code, errOut)
	}
	code, _, errOut = cli("token", "list", "--colour")
	if code != exitUsage || !strings.Contains(errOut, "run mirror token list -h for the flags") ||
		strings.Contains(errOut, "colour") {
		t.Errorf("a wrong flag: %d %q", code, errOut)
	}
}
