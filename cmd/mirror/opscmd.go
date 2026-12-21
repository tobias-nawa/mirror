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
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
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
		return endList(tw, stderr, exit, err)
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
	ids = uniqueIDs(ids)
	if len(ids) == 0 || strings.TrimSpace(*note) == "" {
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

// uniqueIDs drops the repeats of an id, keeping the first, so an id given twice is not reported as ended by the
// acknowledgment of its first copy.
func uniqueIDs(ids []string) []string {
	seen := map[string]bool{}
	out := ids[:0]
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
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

// runCache runs `mirror cache <command>`: the use of the cache of the running mirror against its limits
// (docs/concepts/11-host-operation.md, The command list), and the eviction of the files of a package.
func runCache(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		cacheUsage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "show":
		return cacheShow(args[1:], stdout, stderr)
	case "evict":
		return cacheEvict(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		cacheUsage(stdout)
		return exitOK
	}
	fmt.Fprintf(stderr, "mirror: unknown command \"cache %s\"\n\n", echoArg(args[0]))
	cacheUsage(stderr)
	return exitUsage
}

func cacheUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: mirror cache <command> [--config <path>]

Commands:
  show [--mirror <name>] [--json]
            the use of the cache of this node against its limits: the whole cache, then each mirror
  evict <mirror> <package> [<version>]
            evicts the files of a package, or of one version, that the mirror uses; the hash records stay

Exit code 5: mirror is not running.
`)
}

// cacheEvict evicts the files of a package or a version. The next pull fetches them again, checked against the
// hash records that stay, so it asks no question.
func cacheEvict(args []string, stdout, stderr io.Writer) int {
	set, file := hostFlags("mirror cache evict", stderr)
	names, code := parseMixed(set, args)
	if code >= 0 {
		return code
	}
	if len(names) < 2 || len(names) > 3 {
		fmt.Fprintln(stderr, "mirror cache evict: give a mirror, a package, and a version if you like")
		return exitUsage
	}
	a := hostcall.CacheEvictArgs{Mirror: names[0], Package: names[1]}
	if len(names) == 3 {
		a.Version = names[2]
	}
	return tokenCall(*file, stderr, func(ctx context.Context, c *hostcall.Client) int {
		_, err := c.Call(ctx, hostcall.CallCacheEvict, a, false, func(raw json.RawMessage) error {
			var e hostcall.CacheEvicted
			if err := hostcall.Strict(raw, &e); err != nil {
				return fmt.Errorf("mirror sent an answer that is not valid: %w", err)
			}
			held := ""
			if e.Held > 0 {
				held = fmt.Sprintf("; %d files were being sent and stay, run the command again", e.Held)
			}
			_, err := fmt.Fprintf(stdout, "evicted %d uses, %s%s\n", e.Uses, byteText(e.Bytes), held)
			return err
		})
		if err != nil {
			fmt.Fprintln(stderr, "mirror:", printable(err.Error()))
			return hostcall.Exit(err)
		}
		return exitOK
	})
}

// cacheColumns are the columns of `mirror cache show`.
var cacheColumns = []string{"mirror", "mode", "blobs", "size", "limit"}

func cacheShow(args []string, stdout, stderr io.Writer) int {
	set, file := hostFlags("mirror cache show", stderr)
	name := set.String("mirror", "", "only the mirror with this `name`")
	asJSON := set.Bool("json", false, "print one JSON object per line")
	if code := tokenParse(set, args); code >= 0 {
		return code
	}
	if set.NArg() > 0 {
		fmt.Fprintln(stderr, "mirror cache show: takes no argument; name a mirror with --mirror")
		return exitUsage
	}
	return tokenCall(*file, stderr, func(ctx context.Context, c *hostcall.Client) int {
		enc := json.NewEncoder(stdout)
		tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		if !*asJSON {
			fmt.Fprintln(tw, strings.Join(cacheColumns, "\t"))
		}
		exit, err := c.Call(ctx, hostcall.CallCacheShow, hostcall.CacheShowArgs{Mirror: *name}, false,
			func(raw json.RawMessage) error {
				var u hostcall.CacheUse
				if err := hostcall.Strict(raw, &u); err != nil {
					return fmt.Errorf("mirror sent a line that is not valid: %w", err)
				}
				if *asJSON {
					return enc.Encode(u)
				}
				_, err := fmt.Fprintln(tw, strings.Join(cacheRow(u), "\t"))
				return err
			})
		return endList(tw, stderr, exit, err)
	})
}

// cacheRow is the line of u. The whole cache shows as "(all)"; a mirror without its own cache.max_size has no limit
// of its own, because the global value covers it.
func cacheRow(u hostcall.CacheUse) []string {
	name, limit := u.Mirror, "-"
	if name == "" {
		name = "(all)"
	}
	if u.MaxSize > 0 {
		limit = config.Size(u.MaxSize).String()
	}
	if u.MinFreeDisk > 0 {
		limit += fmt.Sprintf(", %d%% of the disk free", u.MinFreeDisk)
	}
	return []string{printable(name), printable(u.Mode), strconv.FormatInt(u.Blobs, 10), byteText(u.Bytes), limit}
}

// byteText writes n in the largest decimal unit at or below it, with one decimal, such as "1.2GB".
func byteText(n int64) string {
	for _, u := range []struct {
		unit   int64
		suffix string
	}{{1e12, "TB"}, {1e9, "GB"}, {1e6, "MB"}, {1e3, "kB"}} {
		if n >= u.unit {
			return strconv.FormatFloat(float64(n)/float64(u.unit), 'f', 1, 64) + u.suffix
		}
	}
	return strconv.FormatInt(n, 10) + "B"
}

// runBlocked runs `mirror blocked <command>`: the blocks that the audit log recorded, not a fresh decision
// (docs/concepts/11-host-operation.md, The command list).
func runBlocked(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		blockedUsage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "list":
		return listBlocked(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		blockedUsage(stdout)
		return exitOK
	}
	fmt.Fprintf(stderr, "mirror: unknown command \"blocked %s\"\n\n", echoArg(args[0]))
	blockedUsage(stderr)
	return exitUsage
}

func blockedUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: mirror blocked <command> [--config <path>]

Commands:
  list [--since <time>] [--mirror <name>] [--package <name>] [--json]
            the latest recorded block of each version, the newest first, with its reason code. --since is
            RFC 3339 or a duration back from now, at most 90d; default 7d. A version blocked then may pass now.

Exit code 5: mirror is not running.
`)
}

// blockedColumns are the columns of `mirror blocked list`.
var blockedColumns = []string{"time", "mirror", "package", "version", "code"}

func listBlocked(args []string, stdout, stderr io.Writer) int {
	set, file := hostFlags("mirror blocked list", stderr)
	since := set.String("since", "", "the first `time`: RFC 3339, or a duration back from now such as 7d")
	mirror := set.String("mirror", "", "only the mirror with this `name`")
	pkg := set.String("package", "", "only the package with this `name`")
	asJSON := set.Bool("json", false, "print one JSON object per version")
	if code := tokenParse(set, args); code >= 0 {
		return code
	}
	if set.NArg() > 0 {
		fmt.Fprintln(stderr, "mirror blocked list: takes no argument; name a package with --package")
		return exitUsage
	}
	// The server resolves --since with its own clock; the check here only catches a typo early.
	if _, err := flagTime("--since", *since, time.Now()); err != nil {
		fmt.Fprintln(stderr, "mirror blocked list:", err)
		return exitUsage
	}
	a := hostcall.BlockedListArgs{Since: *since, Mirror: *mirror, Package: *pkg}
	return tokenCall(*file, stderr, func(ctx context.Context, c *hostcall.Client) int {
		enc := json.NewEncoder(stdout)
		tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		if !*asJSON {
			fmt.Fprintln(tw, strings.Join(blockedColumns, "\t"))
		}
		exit, err := c.Call(ctx, hostcall.CallBlockedList, a, false, func(raw json.RawMessage) error {
			var b hostcall.BlockedInfo
			if err := hostcall.Strict(raw, &b); err != nil {
				return fmt.Errorf("mirror sent a block that is not valid: %w", err)
			}
			if *asJSON {
				return enc.Encode(b)
			}
			row := []string{b.Time.UTC().Format(minuteForm), b.Mirror, b.Package, b.Version, b.Code}
			for i, v := range row {
				row[i] = printable(v)
			}
			_, err := fmt.Fprintln(tw, strings.Join(row, "\t"))
			return err
		})
		return endList(tw, stderr, exit, err)
	})
}

// endList ends a list in a table: the lines read before an error are printed first, as an export prints its
// lines, and then the error.
func endList(tw *tabwriter.Writer, stderr io.Writer, exit int, err error) int {
	ferr := tw.Flush()
	if err != nil {
		fmt.Fprintln(stderr, "mirror:", printable(err.Error()))
		return hostcall.Exit(err)
	}
	if ferr != nil {
		return exitFail
	}
	return exit
}
