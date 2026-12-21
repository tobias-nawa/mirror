// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"fmt"

	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/hostcall"
	"github.com/tobias-nawa/mirror/internal/safetext"
)

// The limits of the arguments of a token call. A name, a scope, and a mirror name are at most 64 characters; the
// longer limit leaves room for the message to name a value that breaks the rule. The counts are the maxItems of the
// Token schema of the admin API (api/openapi.yaml).
const (
	maxTokenArg     = 256
	maxTokenScopes  = 32
	maxTokenMirrors = 100
	tokenIDLen      = 16
)

// tokenRequest checks the arguments of token.create, which come from the command line of an operator, and returns
// the request for auth. auth checks the name, the kind, the scopes, the form of the mirror names, and the lifetime
// against auth.token_max_expiry; this function checks what auth leaves to its caller: the text rules of the audit
// log, the form of the lifetime, and that each mirror exists. A refusal names the value, except a value with the
// form of a token, which never goes into a message.
func tokenRequest(args hostcall.TokenCreateArgs, mirror func(string) bool) (auth.TokenRequest, *hostcall.Error) {
	if err := checkArgs(args); err != nil {
		return auth.TokenRequest{}, err
	}
	req := auth.TokenRequest{Kind: auth.TokenKind(args.Kind), Name: args.Name, Machine: true, Mirrors: args.Mirrors}
	for _, s := range args.Scopes {
		req.Scopes = append(req.Scopes, auth.Scope(s))
	}
	for _, m := range args.Mirrors {
		if !mirror(m) {
			return auth.TokenRequest{}, invalid(fmt.Sprintf("mirror %q does not exist in the config file", m))
		}
	}
	if args.Expires != "" {
		d, ok := config.ParseDuration(args.Expires)
		switch {
		case !ok:
			return auth.TokenRequest{}, invalid(fmt.Sprintf("--expires %q: write a whole number and d, h, or m, "+
				"such as 90d", args.Expires))
		case d == 0:
			return auth.TokenRequest{}, invalid("--expires 0: a token needs a lifetime; leave the flag out for " +
				"auth.token_expiry")
		}
		req.Lifetime = d
	}
	return req, nil
}

// checkArgs applies the text rules of the audit log to every value of args, and the limits on the counts.
func checkArgs(args hostcall.TokenCreateArgs) *hostcall.Error {
	switch {
	case len(args.Scopes) > maxTokenScopes:
		return invalid(fmt.Sprintf("%d scopes; a token holds at most %d", len(args.Scopes), maxTokenScopes))
	case len(args.Mirrors) > maxTokenMirrors:
		return invalid(fmt.Sprintf("%d mirrors; a token names at most %d", len(args.Mirrors), maxTokenMirrors))
	}
	for _, f := range []struct {
		flag   string
		values []string
	}{
		{"--kind", []string{args.Kind}}, {"--name", []string{args.Name}}, {"--expires", []string{args.Expires}},
		{"--scope", args.Scopes}, {"--mirror", args.Mirrors},
	} {
		for _, v := range f.values {
			if err := checkArg(f.flag, v); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkArg refuses a value that the audit log would refuse, without the value in the message: it may be a token
// that was pasted by mistake, or text that changes the look of a terminal.
func checkArg(flag, v string) *hostcall.Error { return checkArgUpTo(flag, v, maxTokenArg) }

// checkArgUpTo is checkArg with a limit of most bytes.
func checkArgUpTo(flag, v string, most int) *hostcall.Error {
	err := safetext.Check(v, most)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, safetext.ErrToken):
		return invalid(flag + ": the value has the form of a token (mirror_pull_ or mirror_api_). A token never " +
			"goes on the command line; name a token by its id")
	case errors.Is(err, safetext.ErrTooLong):
		return invalid(fmt.Sprintf("%s: the value has more than %d bytes", flag, most))
	}
	return invalid(flag + ": the value is not UTF-8 or holds a control character")
}

// checkTokenID refuses an id that is not 16 digits 0-9 and a-f, the id part of a token.
func checkTokenID(id string) *hostcall.Error {
	if err := checkArg("the token id", id); err != nil {
		return err
	}
	ok := len(id) == tokenIDLen
	for i := 0; ok && i < len(id); i++ {
		c := id[i]
		ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
	}
	if !ok {
		// The value is not repeated: it may be the secret part of a token.
		return invalid("the token id is not valid: an id has 16 digits 0-9 and a-f, as mirror token list shows")
	}
	return nil
}
