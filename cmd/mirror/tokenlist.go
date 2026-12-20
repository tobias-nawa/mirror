// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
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
