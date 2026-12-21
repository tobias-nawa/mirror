// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// runStatus runs `mirror status`: the state of this node from the running mirror (docs/concepts/11-host-operation.md,
// Status). It exits with 5 when mirror is not running, and with --ready with 4 when it runs but does not serve.
func runStatus(args []string, stdout, stderr io.Writer) int {
	flags := newFlagSet("mirror status", stderr)
	file := flags.String("config", "", "the config file `path`; default: $"+configEnv)
	asJSON := flags.Bool("json", false, "print one JSON object")
	ready := flags.Bool("ready", false, "exit with 4 unless mirror serves")
	if code := parseFlags(flags, args, stderr); code >= 0 {
		return code
	}
	c, code := hostClient(configPath(*file), stderr)
	if c == nil {
		return code
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return readyExit(status(ctx, c, *asJSON, stdout, stderr), *ready, stderr)
}

// readyExit turns the exit code 0 of a mirror that runs but does not serve into 4 when ready is set: mirror update
// waits for a new version that serves, not one that only answers.
func readyExit(st statusResult, ready bool, stderr io.Writer) int {
	if !ready || st.exit != exitOK || st.serving {
		return st.exit
	}
	fmt.Fprintln(stderr, "mirror: mirror runs but does not serve yet")
	return hostcall.ExitAttention
}

// hostClient returns the client of the local socket that the config file names. On failure it prints why and
// returns nil and the exit code.
func hostClient(path string, stderr io.Writer) (*hostcall.Client, int) {
	s := config.Defaults()
	if path != "" {
		if s = loadFile(path, stderr); s == nil {
			return nil, exitFail
		}
	}
	return clientFor(s), exitOK
}

// clientFor returns the client of the local socket that the settings s name.
func clientFor(s *config.Settings) *hostcall.Client {
	dir, configured := s.Host.Folder()
	return &hostcall.Client{Dir: dir, Configured: configured, Group: s.Host.Group, Service: s.Host.Service,
		Version: versionText()}
}

// statusResult is the exit code of mirror status and whether the node serves.
type statusResult struct {
	exit    int
	serving bool
}

func status(ctx context.Context, c *hostcall.Client, asJSON bool, stdout, stderr io.Writer) statusResult {
	var st hostcall.Status
	items := 0
	exit, err := c.Call(ctx, hostcall.CallStatus, nil, false, func(raw json.RawMessage) error {
		if items++; items > 1 {
			return errors.New("mirror sent more than one status")
		}
		return hostcall.Strict(raw, &st)
	})
	var nr *hostcall.NotRunningError
	switch {
	case errors.As(err, &nr):
		fmt.Fprintln(stderr, "mirror:", err)
		if asJSON {
			_ = json.NewEncoder(stdout).Encode(map[string]any{"running": false, "socket": nr.Path})
		} else {
			fmt.Fprintf(stdout, "%-12s%s\n", "not running", nr.Path)
		}
		return statusResult{exit: hostcall.ExitNotRunning}
	case err != nil:
		fmt.Fprintln(stderr, "mirror:", err)
		return statusResult{exit: hostcall.Exit(err)}
	case items != 1:
		fmt.Fprintln(stderr, "mirror: mirror sent no status")
		return statusResult{exit: exitFail}
	}
	if asJSON {
		if err := json.NewEncoder(stdout).Encode(st); err != nil {
			return statusResult{exit: exitFail}
		}
		return statusResult{exit: exit, serving: st.Serving}
	}
	serving := "no"
	if st.Serving {
		serving = "yes"
	}
	for _, row := range [][2]string{
		{"node", st.Node},
		{"node id", st.NodeID},
		{"serving", serving},
		{"version", st.Version + ", up " + uptime(time.Since(st.Started))},
	} {
		fmt.Fprintf(stdout, "%-12s%s\n", row[0], printable(row[1]))
	}
	return statusResult{exit: exit, serving: st.Serving}
}

// uptime returns a duration in the largest whole unit: days, hours, or minutes.
func uptime(d time.Duration) string {
	unit := func(n int, one string) string {
		if n == 1 {
			return "1 " + one
		}
		return fmt.Sprintf("%d %ss", n, one)
	}
	switch {
	case d >= 48*time.Hour:
		return unit(int(d/(24*time.Hour)), "day")
	case d >= 2*time.Hour:
		return unit(int(d/time.Hour), "hour")
	}
	return unit(max(int(d/time.Minute), 0), "minute")
}

// printable replaces control characters with "?" before text from outside mirror, such as the host name, reaches a
// terminal (docs/concepts/11-host-operation.md, Rules for every command).
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return '?'
		}
		return r
	}, s)
}

// runUpdateCheck runs `mirror update check`: the result of the last daily check for a new release, from the running
// mirror; --now checks at once (docs/concepts/11-host-operation.md, The command list). It exits with 4 when the
// result needs a person and with 5 when mirror is not running.
func runUpdateCheck(args []string, stdout, stderr io.Writer) int {
	flags := newFlagSet("mirror update check", stderr)
	file := flags.String("config", "", "the config file `path`; default: $"+configEnv)
	now := flags.Bool("now", false, "check at once")
	asJSON := flags.Bool("json", false, "print one JSON object")
	if code := parseFlags(flags, args, stderr); code >= 0 {
		return code
	}
	c, code := hostClient(configPath(*file), stderr)
	if c == nil {
		return code
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return updateCheck(ctx, c, *now, *asJSON, stdout, stderr)
}

func updateCheck(ctx context.Context, c *hostcall.Client, now, asJSON bool, stdout, stderr io.Writer) int {
	var u hostcall.UpdateCheck
	items := 0
	exit, err := c.Call(ctx, hostcall.CallUpdateCheck, hostcall.UpdateCheckArgs{Now: now}, false,
		func(raw json.RawMessage) error {
			if items++; items > 1 {
				return errors.New("mirror sent more than one result")
			}
			return hostcall.Strict(raw, &u)
		})
	switch {
	case err != nil:
		fmt.Fprintln(stderr, "mirror:", err)
		return hostcall.Exit(err)
	case items != 1:
		fmt.Fprintln(stderr, "mirror: mirror sent no result")
		return exitFail
	}
	if asJSON {
		if err := json.NewEncoder(stdout).Encode(u); err != nil {
			return exitFail
		}
		return exit
	}
	for _, row := range updateRows(u) {
		fmt.Fprintf(stdout, "%-12s%s\n", row[0], printable(row[1]))
	}
	return exit
}

// updateRows are the lines of `mirror update check`, in the order of the updates page of the terminal UI.
func updateRows(u hostcall.UpdateCheck) [][2]string {
	day := func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }
	rows := [][2]string{{"running", u.Running}}
	switch {
	case !u.Enabled:
		return append(rows, [2]string{"newest", "unknown"}, [2]string{"check", "off (update.check = false)"})
	case u.Newest == "":
		rows = append(rows, [2]string{"newest", "unknown"})
	default:
		rows = append(rows, [2]string{"newest", u.Newest + ", released " + day(u.Published)})
		if u.Outcome == "cooldown" || u.Outcome == "available" {
			rows = append(rows, [2]string{"offered", "from " + day(u.Offered)})
		}
	}
	last := "none yet"
	if !u.CheckedAt.IsZero() {
		last = day(u.CheckedAt) + ", " + u.Outcome
	}
	rows = append(rows, [2]string{"last check", last})
	if u.Reason != "" {
		rows = append(rows, [2]string{"reason", u.Reason})
	}
	if u.Freshness != "" {
		rows = append(rows, [2]string{"freshness", "newest release unknown: " + u.Freshness})
	}
	return append(rows, [2]string{"next check", day(u.Next)})
}
