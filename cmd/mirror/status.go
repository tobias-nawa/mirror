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

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// runStatus runs `mirror status`: the state of this node from the running mirror (docs/concepts/11-host-operation.md,
// Status). It exits with 5 when mirror is not running.
func runStatus(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("mirror status", flag.ContinueOnError)
	flags.SetOutput(stderr)
	file := flags.String("config", "", "the config file `path`; default: $"+configEnv)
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
	return status(ctx, c, *asJSON, stdout, stderr)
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

func status(ctx context.Context, c *hostcall.Client, asJSON bool, stdout, stderr io.Writer) int {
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
		return hostcall.ExitNotRunning
	case err != nil:
		fmt.Fprintln(stderr, "mirror:", err)
		return hostcall.Exit(err)
	case items != 1:
		fmt.Fprintln(stderr, "mirror: mirror sent no status")
		return exitFail
	}
	if asJSON {
		if err := json.NewEncoder(stdout).Encode(st); err != nil {
			return exitFail
		}
		return exit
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
	return exit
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
