// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// runAudit runs `mirror audit <command>`: the audit log through the running mirror
// (docs/concepts/11-host-operation.md, Audit export).
func runAudit(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		auditUsage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "export":
		return auditExport(args[1:], time.Now(), stdout, stderr)
	case "help", "-h", "--help":
		auditUsage(stdout)
		return exitOK
	}
	fmt.Fprintf(stderr, "mirror: unknown command \"audit %s\"\n\n", echoArg(args[0]))
	auditUsage(stderr)
	return exitUsage
}

func auditUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: mirror audit export [flags] [--config <path>]

Flags:
  --since <time>, --until <time>   the time range; <time> is RFC 3339 or a duration back from now, such as 24h or 7d
  --mirror <name>, --package <name>, --version <version>
  --user <name>                    the entries of a user and of the personal tokens of the user
  --token <id>                     the entries of one token
  --kind pull|change|<kind>        served files, changes of state, or one kind of entry
  --json                           the JSON Lines export: one entry per line, then the head of every node

One line per entry, the oldest first: time, actor, action, mirror, package, version, result.
Exit code 2: wrong flags. Exit code 5: mirror is not running.
`)
}

func auditExport(args []string, now time.Time, stdout, stderr io.Writer) int {
	set, file := hostFlags("mirror audit export", stderr)
	var a hostcall.AuditExportArgs
	since := set.String("since", "", "the first `time`: RFC 3339, or a duration back from now")
	until := set.String("until", "", "the `time` after the last: RFC 3339, or a duration back from now")
	set.StringVar(&a.Mirror, "mirror", "", "one mirror by `name`")
	set.StringVar(&a.Package, "package", "", "one package by `name`")
	set.StringVar(&a.Version, "version", "", "one exact `version`")
	set.StringVar(&a.User, "user", "", "one user by `name`, with the personal tokens of the user")
	set.StringVar(&a.Token, "token", "", "one token by `id`")
	set.StringVar(&a.Kind, "kind", "", "pull, change, or one kind of entry")
	asJSON := set.Bool("json", false, "print the JSON Lines export")
	if code := tokenParse(set, args); code >= 0 {
		return code
	}
	var err error
	if set.NArg() > 0 {
		err = errors.New("takes no argument; every filter is a flag")
	} else if a.User != "" && a.Token != "" {
		err = errors.New("give --user or --token, not both")
	}
	if err == nil {
		a.Since, err = flagTime("--since", *since, now)
	}
	if err == nil {
		a.Until, err = flagTime("--until", *until, now)
	}
	if err != nil {
		fmt.Fprintln(stderr, "mirror audit export:", err)
		return exitUsage
	}
	return tokenCall(*file, stderr, func(ctx context.Context, c *hostcall.Client) int {
		return exportAudit(ctx, c, a, *asJSON, stdout, stderr)
	})
}

// hostFlags returns the flags of a command of the running mirror, with --config.
func hostFlags(name string, stderr io.Writer) (*flag.FlagSet, *string) {
	set := flag.NewFlagSet(name, flag.ContinueOnError)
	set.SetOutput(stderr)
	return set, set.String("config", "", "the config file `path`; default: $"+configEnv)
}

// flagTime reads a time of a flag: RFC 3339, or a duration in the form of the config file back from now. The message
// leaves the value out.
func flagTime(flagName, v string, now time.Time) (*time.Time, error) {
	if v == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if d, ok := config.ParseDuration(v); err != nil && ok && d > 0 {
		t, err = now.Add(-d), nil
	}
	// The audit log stores the years 1 to 9999; an offset can move a parsed time out of them.
	if u := t.UTC(); err == nil && u.Year() >= 1 && u.Year() <= 9999 {
		return &u, nil
	}
	return nil, fmt.Errorf("%s is RFC 3339, such as 2026-12-01T00:00:00Z, or a duration back from now, such as 24h "+
		"or 7d", flagName)
}

// exportAudit prints each line as it arrives, so an export of any length needs no memory for the whole range.
func exportAudit(ctx context.Context, c *hostcall.Client, a hostcall.AuditExportArgs, asJSON bool, stdout,
	stderr io.Writer) int {
	entries := 0
	exit, err := c.Call(ctx, hostcall.CallAuditExport, a, false, func(raw json.RawMessage) error {
		var l hostcall.AuditLine
		if err := hostcall.Strict(raw, &l); err != nil {
			return fmt.Errorf("mirror sent a line of the audit log that is not valid: %w", err)
		}
		if asJSON {
			return printJSONLine(stdout, l.Line)
		}
		row, isEntry, err := auditRow(l)
		if err != nil || !isEntry {
			return err
		}
		entries++
		_, err = fmt.Fprintln(stdout, row)
		return err
	})
	if err != nil {
		fmt.Fprintln(stderr, "mirror:", printable(err.Error()))
		return hostcall.Exit(err)
	}
	if !asJSON {
		fmt.Fprintf(stderr, "%d entries\n", entries)
	}
	return exit
}

// printJSONLine writes one line of the export as compact JSON, which escapes every control character.
func printJSONLine(w io.Writer, line json.RawMessage) error {
	var b bytes.Buffer
	if err := json.Compact(&b, line); err != nil || !bytes.HasPrefix(b.Bytes(), []byte("{")) {
		return errors.New("mirror sent a line of the audit log that is not a JSON object")
	}
	b.WriteByte('\n')
	_, err := w.Write(b.Bytes())
	return err
}

// exportEntry holds the fields of a line of the export that a person reads.
type exportEntry struct {
	Record     string    `json:"record"`
	Time       time.Time `json:"time"`
	Kind       string    `json:"kind"`
	Actor      string    `json:"actor"`
	Mirror     string    `json:"mirror"`
	Package    string    `json:"package"`
	Version    string    `json:"version"`
	Code       string    `json:"code"`
	WouldBlock string    `json:"would_block"`
}

// auditRow returns the line of an entry for a person, each value made safe for a terminal and none empty, and
// false for a head of a node.
func auditRow(l hostcall.AuditLine) (string, bool, error) {
	var e exportEntry
	if err := json.Unmarshal(l.Line, &e); err != nil {
		return "", false, errors.New("mirror sent a line of the audit log that is not valid")
	}
	if e.Record != "entry" {
		return "", false, nil
	}
	actor := e.Actor
	switch {
	case l.ActorName != "" && l.ActorOwner != "":
		actor += " (" + l.ActorName + ", " + l.ActorOwner + ")"
	case l.ActorName != "":
		actor += " (" + l.ActorName + ")"
	}
	result := e.Code
	if result == "" && e.WouldBlock != "" {
		result = "would-block:" + e.WouldBlock
	}
	row := []string{e.Time.UTC().Format(time.RFC3339), actor, e.Kind, e.Mirror, e.Package, e.Version, result}
	for i, v := range row {
		if v = printable(v); v == "" {
			v = "-"
		}
		row[i] = v
	}
	return strings.Join(row, "  "), true, nil
}
