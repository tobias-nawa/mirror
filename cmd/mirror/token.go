// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// runToken runs `mirror token <command>`: the machine tokens, through the running mirror
// (docs/concepts/11-host-operation.md, Tokens).
func runToken(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		tokenUsage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "create":
		return tokenCreate(args[1:], stdout, stderr)
	case "list":
		return tokenList(args[1:], stdout, stderr)
	case "rotate":
		return tokenRotate(args[1:], stdout, stderr)
	case "revoke":
		return tokenRevoke(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		tokenUsage(stdout)
		return exitOK
	}
	fmt.Fprintf(stderr, "mirror: unknown command \"token %s\"\n\n", echoArg(args[0]))
	tokenUsage(stderr)
	return exitUsage
}

func tokenUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: mirror token <command> [--config <path>]

Commands:
  create --kind pull --name <name> [--mirror <name>]... [--expires <duration>] [--json]
  create --kind api --name <name> --scope <scope>... [--expires <duration>] [--json]
            create a machine token; the token goes to stdout, once
  list [--json]      every token with its state; never a token value
  rotate <id>        create the successor of a machine token; the old one works for auth.token_rotation_overlap
  revoke <id> [--yes]
            revoke a token from the next request on; asks first, and needs --yes without a terminal

<duration> has the form of the config file, such as 90d or 12h. Exit code 5: mirror is not running.
`)
}

// listFlag collects the values of a flag that may be repeated.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func tokenFlags(name string, stderr io.Writer) (*flag.FlagSet, *string) {
	set := flag.NewFlagSet("mirror token "+name, flag.ContinueOnError)
	set.SetOutput(stderr)
	return set, set.String("config", "", "the config file `path`; default: $"+configEnv)
}

func tokenCreate(args []string, stdout, stderr io.Writer) int {
	set, file := tokenFlags("create", stderr)
	var a hostcall.TokenCreateArgs
	var scopes, mirrors listFlag
	set.StringVar(&a.Kind, "kind", "", "pull or api")
	set.StringVar(&a.Name, "name", "", "the `name` of the token")
	set.Var(&scopes, "scope", "a `scope` of an API token; repeat the flag for more")
	set.Var(&mirrors, "mirror", "limit a pull token to the mirror `name`; repeat the flag for more")
	set.StringVar(&a.Expires, "expires", "", "the lifetime, such as 90d; default: auth.token_expiry")
	asJSON := set.Bool("json", false, "print one JSON object with the token")
	if code := tokenParse(set, args); code >= 0 {
		return code
	}
	if set.NArg() > 0 || a.Kind == "" || a.Name == "" {
		fmt.Fprintln(stderr, "mirror token create: give --kind and --name, and no other argument")
		return exitUsage
	}
	a.Scopes, a.Mirrors = scopes, mirrors
	return tokenCall(*file, stderr, func(ctx context.Context, c *hostcall.Client) int {
		got, code := callOne[hostcall.TokenCreated](ctx, c, hostcall.CallTokenCreate, a, false, stderr)
		if code != exitOK {
			return code
		}
		return printCreated(got, *asJSON, stdout, stderr)
	})
}

func tokenRotate(args []string, stdout, stderr io.Writer) int {
	set, path := tokenFlags("rotate", stderr)
	id, file, code := tokenIDCommand("rotate", set, path, args, stderr)
	if code >= 0 {
		return code
	}
	return tokenCall(file, stderr, func(ctx context.Context, c *hostcall.Client) int {
		got, code := callOne[hostcall.TokenCreated](ctx, c, hostcall.CallTokenRotate, hostcall.TokenIDArgs{ID: id},
			false, stderr)
		if code != exitOK {
			return code
		}
		return printCreated(got, false, stdout, stderr)
	})
}

// tokenIDCommand reads the arguments of a command that takes one token id, before, between, or after the flags.
func tokenIDCommand(name string, set *flag.FlagSet, path *string, args []string, stderr io.Writer) (id, file string,
	code int) {
	ids, code := parseMixed(set, args)
	if code >= 0 {
		return "", "", code
	}
	if len(ids) != 1 {
		// The arguments are not repeated: one of them may be a token pasted by mistake.
		fmt.Fprintf(stderr, "mirror token %s: give one token id, as mirror token list shows\n", name)
		return "", "", exitUsage
	}
	return ids[0], *path, -1
}

// parseMixed parses flags before, between, and after the arguments, and returns the arguments, and the exit code
// when the command ends here or -1.
func parseMixed(set *flag.FlagSet, args []string) ([]string, int) {
	var out []string
	for {
		if code := tokenParse(set, args); code >= 0 {
			return nil, code
		}
		// The flag package stops at the first argument that is not a flag; the flags after it are parsed again.
		if args = set.Args(); len(args) == 0 {
			return out, -1
		}
		out, args = append(out, args[0]), args[1:]
	}
}

// tokenParse parses the flags and returns the exit code when the command ends here, or -1. The flag package has
// printed the reason of a wrong flag.
func tokenParse(set *flag.FlagSet, args []string) int {
	if code := checkFlagArgs(set, args); code >= 0 {
		return code
	}
	switch err := set.Parse(args); {
	case errors.Is(err, flag.ErrHelp):
		return exitOK
	case err != nil:
		return exitUsage
	}
	return -1
}

// tokenCall runs call with the client of the local socket that the config file at file names, and with a context
// that ends on Ctrl-C.
func tokenCall(file string, stderr io.Writer, call func(context.Context, *hostcall.Client) int) int {
	c, code := hostClient(configPath(file), stderr)
	if c == nil {
		return code
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return call(ctx, c)
}

// callOne sends one call whose answer is one item; confirmed is the answer of the operator to the question of a call
// that destroys something, and decodes the item strictly. On failure it prints the reason
// and returns the exit code; the error of the server never holds a token value.
func callOne[T any](ctx context.Context, c *hostcall.Client, call string, args any, confirmed bool,
	stderr io.Writer) (T, int) {
	var got T
	items := 0
	exit, err := c.Call(ctx, call, args, confirmed, func(raw json.RawMessage) error {
		if items++; items > 1 {
			return errors.New("mirror sent more than one answer")
		}
		return hostcall.Strict(raw, &got)
	})
	switch {
	case err != nil:
		fmt.Fprintln(stderr, "mirror:", printable(err.Error()))
		return got, hostcall.Exit(err)
	case items != 1:
		fmt.Fprintln(stderr, "mirror: mirror sent no answer")
		return got, exitFail
	}
	return got, exit
}

// printCreated writes a new token: the token alone on stdout, its id and expiry on stderr; or with asJSON one
// object on stdout. The token goes nowhere else.
func printCreated(t hostcall.TokenCreated, asJSON bool, stdout, stderr io.Writer) int {
	if !isTokenValue(t.Token) {
		fmt.Fprintln(stderr, "mirror: mirror sent a token that is not valid; nothing was printed")
		return exitFail
	}
	if asJSON {
		if err := json.NewEncoder(stdout).Encode(t); err != nil {
			return exitFail
		}
		return exitOK
	}
	if _, err := fmt.Fprintln(stdout, t.Token); err != nil {
		return exitFail
	}
	line := fmt.Sprintf("created %s, expires %s", printable(t.ID), t.Expires.UTC().Format(time.RFC3339))
	if t.RotatedFrom != "" && t.OldWorksUntil != nil {
		line += fmt.Sprintf("; %s works until %s", printable(t.RotatedFrom),
			t.OldWorksUntil.UTC().Format(time.RFC3339))
	}
	fmt.Fprintln(stderr, line)
	return exitOK
}

// isTokenValue reports whether v has the form of a token, so nothing else reaches the terminal in its place.
func isTokenValue(v string) bool {
	if !strings.HasPrefix(v, "mirror_pull_") && !strings.HasPrefix(v, "mirror_api_") {
		return false
	}
	for i := range len(v) {
		if c := v[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}
