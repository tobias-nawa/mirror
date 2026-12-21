// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// runAlert runs `mirror alert <command>`: the active alerts of the running mirror, and their acknowledgment by the
// operator of the host (docs/concepts/11-host-operation.md, The command list; decision 0051).
func runAlert(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		alertUsage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "list":
		return alertList(args[1:], stdout, stderr)
	case "ack":
		return alertAck(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		alertUsage(stdout)
		return exitOK
	}
	fmt.Fprintf(stderr, "mirror: unknown command \"alert %s\"\n\n", echoArg(args[0]))
	alertUsage(stderr)
	return exitUsage
}

func alertUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: mirror alert <command> [--config <path>]

Commands:
  list [--json]
            the active alerts, the newest first
  ack <id>... --note <text> [--json]
            acknowledge alerts of events; the note says what you checked. An alert that your own action
            caused needs another person.

Exit code 1: an alert was not acknowledged. Exit code 5: mirror is not running.
`)
}

// alertColumns are the columns of `mirror alert list`.
var alertColumns = []string{"id", "severity", "kind", "count", "raised", "subject"}

func alertList(args []string, stdout, stderr io.Writer) int {
	set, file := hostFlags("mirror alert list", stderr)
	asJSON := set.Bool("json", false, "print one JSON object per alert")
	if code := tokenParse(set, args); code >= 0 {
		return code
	}
	if set.NArg() > 0 {
		fmt.Fprintln(stderr, "mirror alert list: takes no argument")
		return exitUsage
	}
	return tokenCall(*file, stderr, func(ctx context.Context, c *hostcall.Client) int {
		enc := json.NewEncoder(stdout)
		tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		if !*asJSON {
			fmt.Fprintln(tw, strings.Join(alertColumns, "\t"))
		}
		exit, err := c.Call(ctx, hostcall.CallAlertList, struct{}{}, false, func(raw json.RawMessage) error {
			var a hostcall.AlertInfo
			if err := hostcall.Strict(raw, &a); err != nil {
				return fmt.Errorf("mirror sent an alert that is not valid: %w", err)
			}
			if *asJSON {
				return enc.Encode(a)
			}
			_, err := fmt.Fprintln(tw, strings.Join(alertRow(a), "\t"))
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

// alertRow is the line of a, each value made safe for a terminal and none empty.
func alertRow(a hostcall.AlertInfo) []string {
	row := []string{a.ID, a.Severity, a.Kind, strconv.FormatInt(a.Count, 10), a.RaisedAt.UTC().Format(minuteForm),
		subjectText(a.Subject)}
	for i, v := range row {
		if v = printable(v); v == "" {
			v = "-"
		}
		row[i] = v
	}
	return row
}

// subjectText is the subject of an alert as name=value pairs, in the order of the alert model.
func subjectText(s hostcall.AlertSubject) string {
	var parts []string
	for _, f := range []struct{ name, v string }{{"mirror", s.Mirror}, {"type", s.Type}, {"package", s.Package},
		{"version", s.Version}, {"file", s.File}, {"port", s.Port}, {"certificate", s.Certificate},
		{"setting", s.Setting}, {"token", s.Token}, {"node", s.Node}, {"value", s.Value}, {"limit", s.Limit}} {
		if f.v != "" {
			parts = append(parts, f.name+"="+f.v)
		}
	}
	if len(s.Refused) > 0 {
		parts = append(parts, "refused="+strings.Join(s.Refused, ","))
	}
	return strings.Join(parts, " ")
}

// ackReasons are the texts of the reasons of an alert that was not acknowledged.
var ackReasons = map[string]string{
	hostcall.AckNotFound:  "no alert has this id",
	hostcall.AckEnded:     "the alert ended already",
	hostcall.AckMeasured:  "the alert ends when its condition ends and cannot be acknowledged",
	hostcall.AckOwnAction: "your own action caused an event of the alert; another person acknowledges it",
}

// alertAck acknowledges alerts. It ends alerts of events and destroys nothing, so it asks no question; the note is
// required.
func alertAck(args []string, stdout, stderr io.Writer) int {
	set, path := hostFlags("mirror alert ack", stderr)
	note := set.String("note", "", "what you checked, at most 1000 bytes; required")
	asJSON := set.Bool("json", false, "print one JSON object per alert")
	ids, code := parseMixed(set, args)
	if code >= 0 {
		return code
	}
	if len(ids) == 0 || *note == "" {
		fmt.Fprintln(stderr, "mirror alert ack: give the ids of the alerts, as mirror alert list shows, and --note "+
			"with what you checked")
		return exitUsage
	}
	return tokenCall(*path, stderr, func(ctx context.Context, c *hostcall.Client) int {
		enc := json.NewEncoder(stdout)
		exit := exitOK
		_, err := c.Call(ctx, hostcall.CallAlertAck, hostcall.AlertAckArgs{IDs: ids, Note: *note}, false,
			func(raw json.RawMessage) error {
				var a hostcall.AlertAcked
				if err := hostcall.Strict(raw, &a); err != nil {
					return fmt.Errorf("mirror sent an outcome that is not valid: %w", err)
				}
				if a.Reason != "" {
					exit = exitFail
				}
				if *asJSON {
					return enc.Encode(a)
				}
				return printAcked(stdout, a)
			})
		if err != nil {
			fmt.Fprintln(stderr, "mirror:", printable(err.Error()))
			return hostcall.Exit(err)
		}
		return exit
	})
}

// printAcked prints the line of one outcome.
func printAcked(w io.Writer, a hostcall.AlertAcked) error {
	if a.Reason == "" {
		_, err := fmt.Fprintf(w, "acknowledged %s\n", printable(a.ID))
		return err
	}
	text, ok := ackReasons[a.Reason]
	if !ok {
		text = printable(a.Reason)
	}
	_, err := fmt.Fprintf(w, "not acknowledged %s: %s\n", printable(a.ID), text)
	return err
}
