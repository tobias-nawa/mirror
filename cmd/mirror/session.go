// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// runSession runs `mirror session <command>`: the login sessions of the web UI, through the running mirror
// (docs/concepts/11-host-operation.md, The command list).
func runSession(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		sessionUsage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "list":
		return sessionList(args[1:], stdout, stderr)
	case "end":
		return sessionEnd(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		sessionUsage(stdout)
		return exitOK
	}
	fmt.Fprintf(stderr, "mirror: unknown command \"session %s\"\n\n", echoArg(args[0]))
	sessionUsage(stderr)
	return exitUsage
}

func sessionUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: mirror session <command> [--config <path>]

Commands:
  list [--user <name>] [--json]
            the sessions, by reference; never the value of a session
  end <ref> [--yes] [--json]
            log the session out; asks first, and needs --yes without a terminal

Exit code 5: mirror is not running.
`)
}

// minuteForm is the form of the times of a session for a person.
const minuteForm = "2006-01-02 15:04"

// sessionColumns are the columns of `mirror session list`.
var sessionColumns = []string{"ref", "user", "port", "created", "expires", "last seen"}

func sessionList(args []string, stdout, stderr io.Writer) int {
	set, file := hostFlags("mirror session list", stderr)
	var a hostcall.SessionListArgs
	set.StringVar(&a.User, "user", "", "the sessions of the user `name`")
	asJSON := set.Bool("json", false, "print one JSON object per session")
	if code := tokenParse(set, args); code >= 0 {
		return code
	}
	if set.NArg() > 0 {
		fmt.Fprintln(stderr, "mirror session list: takes no argument")
		return exitUsage
	}
	return tokenCall(*file, stderr, func(ctx context.Context, c *hostcall.Client) int {
		enc := json.NewEncoder(stdout)
		tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		if !*asJSON {
			fmt.Fprintln(tw, strings.Join(sessionColumns, "\t"))
		}
		exit, err := c.Call(ctx, hostcall.CallSessionList, a, false, func(raw json.RawMessage) error {
			var s hostcall.SessionInfo
			if err := hostcall.Strict(raw, &s); err != nil {
				return fmt.Errorf("mirror sent a session that is not valid: %w", err)
			}
			if *asJSON {
				return enc.Encode(s)
			}
			_, err := fmt.Fprintln(tw, strings.Join(sessionRow(s), "\t"))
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
	})
}

// sessionRow is the line of s, each value made safe for a terminal and none empty.
func sessionRow(s hostcall.SessionInfo) []string {
	seen := "-"
	if s.LastSeen != nil {
		seen = s.LastSeen.UTC().Format(minuteForm)
	}
	row := []string{s.Ref, s.User.Name, s.Port, s.CreatedAt.UTC().Format(minuteForm),
		s.ExpiresAt.UTC().Format(minuteForm), seen}
	for i, v := range row {
		if v = printable(v); v == "" {
			v = "-"
		}
		row[i] = v
	}
	return row
}

// sessionEnd ends a session. It logs a person out, so it runs only after y to the question on a terminal, or with
// --yes (docs/concepts/11-host-operation.md, Confirmation).
func sessionEnd(args []string, stdout, stderr io.Writer) int {
	set, path := hostFlags("mirror session end", stderr)
	yes := set.Bool("yes", false, "end the session without the question")
	asJSON := set.Bool("json", false, "print one JSON object")
	refs, code := parseMixed(set, args)
	if code >= 0 {
		return code
	}
	if len(refs) != 1 {
		// The arguments are not repeated: one of them may be a session cookie pasted by mistake.
		fmt.Fprintln(stderr, "mirror session end: give one session reference, as mirror session list shows")
		return exitUsage
	}
	ref := refs[0]
	// The question repeats the reference, so a cookie pasted in its place is refused first and never echoed.
	if bad := checkSessionRef(ref); bad != nil {
		fmt.Fprintln(stderr, "mirror:", bad.Message)
		return exitFail
	}
	if !*yes && !confirmEnd(ref, stderr) {
		return exitFail
	}
	return tokenCall(*path, stderr, func(ctx context.Context, c *hostcall.Client) int {
		got, code := callOne[hostcall.SessionEnded](ctx, c, hostcall.CallSessionEnd,
			hostcall.SessionEndArgs{Ref: ref}, true, stderr)
		if code != exitOK {
			return code
		}
		if *asJSON {
			if err := json.NewEncoder(stdout).Encode(got); err != nil {
				return exitFail
			}
			return exitOK
		}
		fmt.Fprintf(stdout, "ended %s\n", printable(got.Ref))
		return exitOK
	})
}

// confirmEnd asks the operator on the terminal and reports whether the answer is y. Without a terminal it refuses
// and names --yes.
func confirmEnd(ref string, stderr io.Writer) bool {
	in, terminal := answerIn()
	if !terminal {
		fmt.Fprintln(stderr, "mirror session end: no terminal to ask; pass --yes to end the session without the "+
			"question")
		return false
	}
	fmt.Fprintf(stderr, "End session %s? Its person is logged out. [y/N] ", ref)
	line, _ := bufio.NewReaderSize(io.LimitReader(in, 64), 64).ReadString('\n')
	if strings.EqualFold(strings.TrimSpace(line), "y") {
		return true
	}
	fmt.Fprintln(stderr, "mirror session end: canceled; nothing changed. Pass --yes to end it without the question.")
	return false
}
