// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// fakeToken returns a value with the form of a token, built at run time so no scanner takes it for a real one.
func fakeToken(kind string) string {
	return "mirror_" + kind + "_" + strings.Repeat("ab", 8) + "_" + strings.Repeat("cd", 32)
}

// refusal is a command that mirror refuses, with its exit code and a text of stderr.
type refusal struct {
	name string
	args []string
	code int
	want string
}

// refusals are the refused commands for the config file path, a personal token, and a value with the form of a
// token.
func refusals(path, personal, tok string) []refusal {
	create := []string{"token", "create", "--config", path}
	c := func(args ...string) []string { return append(slices.Clone(create), args...) }
	fail := hostcall.ExitFail
	return []refusal{
		{"no kind", c("--name", "x"), exitUsage, "give --kind and --name"},
		{"no name", c("--kind", "pull"), exitUsage, "give --kind and --name"},
		{"an argument", c("--kind", "pull", "--name", "x", "extra"), exitUsage, "no other argument"},
		{"unknown flag", c("--owner", "x"), exitUsage, "flag provided but not defined"},
		{"kind", c("--kind", "ssh", "--name", "x"), fail, `unknown kind "ssh"`},
		{"name", c("--kind", "pull", "--name", "a b"), fail, `token name "a b"`},
		{"mirror", c("--kind", "pull", "--name", "x", "--mirror", "nope"), fail, `mirror "nope" does not exist`},
		{"mirror of an API token", c("--kind", "api", "--name", "x", "--scope", "audit.read", "--mirror", "npmjs"),
			fail, "only a pull token is limited to mirrors"},
		{"scope no token holds", c("--kind", "api", "--name", "x", "--scope", "users.write"), fail,
			"cannot hold users.write"},
		{"decision of a person", c("--kind", "api", "--name", "x", "--scope", "exemptions.approve"), fail,
			"cannot hold exemptions.approve"},
		{"unknown scope", c("--kind", "api", "--name", "x", "--scope", "root"), fail, `unknown scope "root"`},
		{"no scope", c("--kind", "api", "--name", "x"), fail, "needs at least one scope"},
		{"too long", c("--kind", "pull", "--name", "x", "--expires", "400d"), fail,
			"a lifetime of 400d is longer than auth.token_max_expiry, 365d"},
		{"form of the lifetime", c("--kind", "pull", "--name", "x", "--expires", "5x"), fail, `--expires "5x"`},
		{"no lifetime", c("--kind", "pull", "--name", "x", "--expires", "0"), fail, "needs a lifetime"},
		{"token as name", c("--kind", "pull", "--name", tok), fail, "may be a token and is not repeated"},
		{"token as scope", c("--kind", "api", "--name", "x", "--scope", tok), fail,
			"may be a token and is not repeated"},
		{"control character", c("--kind", "pull", "--name", "x\x1b[2J"), fail, "control character"},
		{"rotate a token value", []string{"token", "rotate", tok, "--config", path}, fail,
			"may be a token and is not repeated"},
		{"rotate an unknown id", []string{"token", "rotate", "0123456789abcdef", "--config", path}, fail,
			"no token with id 0123456789abcdef"},
		{"rotate a bad id", []string{"token", "rotate", "XYZ", "--config", path}, fail, "the token id is not valid"},
		{"rotate a personal token", []string{"token", "rotate", personal, "--config", path}, fail,
			"only the owner rotates a personal token"},
		{"revoke an unknown id", []string{"token", "revoke", "--config", path, "--yes", "0123456789abcdef"}, fail,
			"no token with id"},
		{"revoke without an id", []string{"token", "revoke", "--config", path}, exitUsage, "give one token id"},
		{"revoke two ids", []string{"token", "revoke", "a", "b", "--config", path}, exitUsage, "give one token id"},
		{"list with an argument", []string{"token", "list", "x", "--config", path}, exitUsage, "takes no argument"},
		{"no command", []string{"token"}, exitUsage, "Usage: mirror token"},
		{"unknown command", []string{"token", "mint"}, exitUsage, `unknown command "token mint"`},
		{"missing config", []string{"token", "list", "--config", path + ".none"}, exitFail, "cannot read"},
	}
}

func TestTokenRefusals(t *testing.T) {
	t.Parallel()
	r, path := tokenMirror(t, nil)
	personal := personalToken(t, r)
	before, _ := tokenEntries(t, r)
	tok := fakeToken("pull")
	for _, c := range refusals(path, personal, tok) {
		checkRefusal(t, c, tok)
	}

	// The operator revokes the personal token, and the list names its owner.
	if code, out, errOut := cli("token", "revoke", personal, "--config", path, "--yes"); code != exitOK ||
		out != "revoked "+personal+"\n" {
		t.Errorf("revoke a personal token = %d %q %q", code, out, errOut)
	}
	list := tokenListJSON(t, path)
	if len(list) != 1 || list[0].Owner == nil || list[0].Owner.Name != "carol" || list[0].State != "revoked" {
		t.Fatalf("list = %+v", list)
	}
	if list[0].CreatedByName != "carol" || list[0].CreatedBy == "carol" {
		t.Errorf("created by %s (%s)", list[0].CreatedBy, list[0].CreatedByName)
	}
	if after, _ := tokenEntries(t, r); len(after) != len(before)+1 {
		t.Errorf("a refusal wrote an entry: %d entries before, %d after", len(before), len(after))
	}
	if code, out, _ := cli("token", "help"); code != exitOK || !strings.Contains(out, "Usage: mirror token") {
		t.Errorf("help = %d", code)
	}
}

// checkRefusal runs the command of c and checks its exit code and message, which never repeats tok or an escape.
func checkRefusal(t *testing.T, c refusal, tok string) {
	t.Helper()
	code, out, errOut := cli(c.args...)
	if code != c.code || out != "" || !strings.Contains(errOut, c.want) {
		t.Errorf("%s: %d, stdout %q, stderr %q; want %d and %q", c.name, code, out, errOut, c.code, c.want)
	}
	if strings.Contains(errOut, tok) || strings.Contains(errOut, "\x1b") {
		t.Errorf("%s: stderr repeats the value: %q", c.name, errOut)
	}
}

func TestTokenWhileMirrorIsStopped(t *testing.T) {
	t.Parallel()
	r, path := tokenMirror(t, nil)
	r.stop()
	for _, args := range [][]string{{"token", "list"}, {"token", "create", "--kind", "pull", "--name", "x"},
		{"token", "revoke", "--yes", "0123456789abcdef"}, {"token", "rotate", "0123456789abcdef"}} {
		code, out, errOut := cli(append(args, "--config", path)...)
		if code != hostcall.ExitNotRunning || out != "" || !strings.Contains(errOut, "mirror is not running") {
			t.Errorf("%v while mirror is stopped = %d, %q, %q", args, code, out, errOut)
		}
	}
}

// personalToken creates the user carol and her pull token, as she does after a login, and returns its id.
func personalToken(t *testing.T, r *running) string {
	t.Helper()
	ctx := context.Background()
	id, err := r.n.accounts.CreateUser(ctx, operatorActor(), auth.NewUser{Name: "carol", Role: auth.Developer,
		Password: "correct horse battery staple"})
	if err != nil {
		t.Fatal(err)
	}
	carol := auth.PersonActor(auth.Person{ID: id, Name: "carol", Role: auth.Developer}).From(auth.Origin{
		Port: auth.UserPort, Address: netip.MustParseAddr("192.0.2.7")})
	tk, err := r.n.accounts.CreateToken(ctx, carol, auth.TokenRequest{Kind: auth.PullToken, Name: "laptop",
		Port: auth.UserPort})
	if err != nil {
		t.Fatal(err)
	}
	return tk.ID
}

// operatorActor is an operator on the host, as the local socket names one.
func operatorActor() auth.Actor {
	return auth.LocalActor("test").From(auth.Origin{Notes: []auth.Note{{Name: "uid", Value: "0"},
		{Name: "pid", Value: "1"}}})
}
