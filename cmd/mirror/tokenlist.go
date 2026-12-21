// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// tokenColumns are the columns of `mirror token list`, in the words of docs/concepts/11-host-operation.md, Tokens.
var tokenColumns = []string{"id", "name", "kind", "owner", "created by", "scopes", "mirrors", "created", "expires",
	"last used", "state"}

func tokenList(args []string, stdout, stderr io.Writer) int {
	set, file := tokenFlags("list", stderr)
	asJSON := set.Bool("json", false, "print one JSON object per token")
	if code := tokenParse(set, args); code >= 0 {
		return code
	}
	if set.NArg() > 0 {
		fmt.Fprintln(stderr, "mirror token list: takes no argument")
		return exitUsage
	}
	return tokenCall(*file, stderr, func(ctx context.Context, c *hostcall.Client) int {
		return listTokens(ctx, c, *asJSON, stdout, stderr)
	})
}

// listTokens prints one line per token. With asJSON each token goes out as it arrives; the table waits for the last
// one, so its columns line up.
func listTokens(ctx context.Context, c *hostcall.Client, asJSON bool, stdout, stderr io.Writer) int {
	enc := json.NewEncoder(stdout)
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	if !asJSON {
		fmt.Fprintln(tw, strings.Join(tokenColumns, "\t"))
	}
	exit, err := c.Call(ctx, hostcall.CallTokenList, nil, false, func(raw json.RawMessage) error {
		var t hostcall.TokenInfo
		if err := hostcall.Strict(raw, &t); err != nil {
			return fmt.Errorf("mirror sent a token that is not valid: %w", err)
		}
		if asJSON {
			return enc.Encode(t)
		}
		_, err := fmt.Fprintln(tw, strings.Join(tokenRow(t), "\t"))
		return err
	})
	if err != nil {
		fmt.Fprintln(stderr, "mirror:", printable(err.Error()))
		return hostcall.Exit(err)
	}
	if err := tw.Flush(); err != nil {
		return exitFail
	}
	return exit
}

// tokenRow is the line of t, each value made safe for a terminal and none empty, so the columns stay apart.
func tokenRow(t hostcall.TokenInfo) []string {
	owner := "machine"
	if t.Owner != nil {
		owner = t.Owner.Name
	}
	mirrors := "-"
	switch {
	case len(t.Mirrors) > 0:
		mirrors = strings.Join(t.Mirrors, ",")
	case t.Kind == "pull":
		mirrors = "all"
	}
	scopes := "-"
	if len(t.Scopes) > 0 {
		scopes = strings.Join(t.Scopes, ",")
	}
	used := "unknown"
	if t.LastUsedAt != nil {
		used = t.LastUsedAt.UTC().Format("2006-01-02 15:04")
	}
	row := []string{t.ID, t.Name, t.Kind, owner, t.CreatedByName, scopes, mirrors,
		t.CreatedAt.UTC().Format(time.DateOnly), t.ExpiresAt.UTC().Format(time.DateOnly), used, t.State}
	for i, v := range row {
		// printable also replaces a tab, which would start a new column.
		if v = printable(v); v == "" {
			v = "-"
		}
		row[i] = v
	}
	return row
}

// answerIn returns the input that answers a question, and whether it is a terminal. A variable, so a test can
// stand in for the terminal.
var answerIn = stdinTerminal

// stdinTerminal is stdin and whether it is a terminal.
func stdinTerminal() (io.Reader, bool) {
	return os.Stdin, isTerminal(os.Stdin)
}

// tokenRevoke revokes a token. A revocation destroys a credential, so it runs only after y to the question on a
// terminal, or with --yes (docs/concepts/11-host-operation.md, Confirmation).
func tokenRevoke(args []string, stdout, stderr io.Writer) int {
	set, path := tokenFlags("revoke", stderr)
	yes := set.Bool("yes", false, "revoke without the question")
	id, file, code := tokenIDCommand("revoke", set, path, args, stderr)
	if code >= 0 {
		return code
	}
	// The question repeats the id, so a token pasted in its place is refused first and never echoed.
	if bad := checkTokenID(id); bad != nil {
		fmt.Fprintln(stderr, "mirror:", printable(bad.Message))
		return exitFail
	}
	if !*yes && !confirmRevoke(id, stderr) {
		return exitFail
	}
	return tokenCall(file, stderr, func(ctx context.Context, c *hostcall.Client) int {
		got, code := callOne[hostcall.TokenRevoked](ctx, c, hostcall.CallTokenRevoke, hostcall.TokenIDArgs{ID: id},
			true, stderr)
		if code != exitOK {
			return code
		}
		if got.Already {
			fmt.Fprintf(stdout, "revoked %s on %s\n", printable(got.ID), got.RevokedAt.UTC().Format(time.RFC3339))
		} else {
			fmt.Fprintf(stdout, "revoked %s\n", printable(got.ID))
		}
		return exitOK
	})
}

// confirmRevoke asks the operator on the terminal and reports whether the answer is y. Without a terminal there is
// nobody to ask: it refuses and names --yes.
func confirmRevoke(id string, stderr io.Writer) bool {
	in, terminal := answerIn()
	if !terminal {
		fmt.Fprintln(stderr, "mirror token revoke: no terminal to ask; pass --yes to revoke without the question")
		return false
	}
	fmt.Fprintf(stderr, "Revoke token %s? Builds that use it stop. [y/N] ", printable(id))
	line, _ := bufio.NewReaderSize(io.LimitReader(in, 64), 64).ReadString('\n')
	if strings.EqualFold(strings.TrimSpace(line), "y") {
		return true
	}
	fmt.Fprintln(stderr, "mirror token revoke: canceled; nothing changed. Pass --yes to revoke without the question.")
	return false
}
