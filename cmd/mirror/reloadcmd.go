// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// configReload runs `mirror config reload [--check]`: the running mirror reads its config file again and puts it in
// force as a whole, or with --check only says whether it could (docs/concepts/07-configuration.md, Reload).
func configReload(args []string, stdout, stderr io.Writer) int {
	flags := newFlags("reload", stderr)
	file := flags.String("config", "", "the config file `path`; default: $"+configEnv)
	check := flags.Bool("check", false, "ask whether the running mirror can reload the file, and change nothing")
	yes := flags.Bool("yes", false, "reload without the question, also when the reload stops serving something")
	if code := parseFlags(flags, args, stderr); code >= 0 {
		return code
	}
	path := configPath(*file)
	if path == "" {
		fmt.Fprintf(stderr, "mirror config reload: no config file. Name it with --config or %s.\n", configEnv)
		return exitUsage
	}
	// Step 1: the checks of the file itself, before the running mirror is asked. The running mirror then runs every
	// check of the start, with the rights of the service: the key file, the TLS files, and the secrets.
	s := loadFile(path, stderr)
	if s == nil {
		return exitFail
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		fmt.Fprintf(stderr, "mirror config reload: %v\n", err)
		return exitFail
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	a := hostcall.ConfigReloadArgs{File: resolvedPath(abs), Check: *check}
	return reloadCall(ctx, clientFor(s), a, *yes, stdout, stderr)
}

// reloadAnswer collects the items of the answer: the head first, then the keys it counts.
type reloadAnswer struct {
	head    hostcall.ConfigReloadHead
	items   int
	changes []hostcall.ConfigChange
}

// complete reports whether the answer has its head and every key that the head counts.
func (r *reloadAnswer) complete() bool { return r.items > 0 && len(r.changes) == r.head.Keys }

func (r *reloadAnswer) item(raw json.RawMessage) error {
	if r.items++; r.items == 1 {
		return hostcall.Strict(raw, &r.head)
	}
	if len(r.changes) >= r.head.Keys {
		return errors.New("mirror sent more keys than it counted")
	}
	var c hostcall.ConfigChange
	if err := hostcall.Strict(raw, &c); err != nil {
		return err
	}
	r.changes = append(r.changes, c)
	return nil
}

// reloadCall sends the call config.reload and prints the answer: the keys on stdout, the warnings and the reason of
// a refusal on stderr. A reload asks the running mirror first what it would change; when it would stop serving
// something, it runs only after y to the question on a terminal, or with yes (docs/concepts/11-host-operation.md,
// Confirmation), and the call names the lines that the operator confirmed.
func reloadCall(ctx context.Context, c *hostcall.Client, a hostcall.ConfigReloadArgs, yes bool,
	stdout, stderr io.Writer) int {
	if !a.Check {
		probe := a
		probe.Check = true
		ans, _, err := sendReload(ctx, c, probe, false)
		if err != nil || !ans.complete() {
			return printReload(stdout, stderr, probe, ans, err)
		}
		if len(ans.head.Stops) > 0 && !confirmStops(ans.head.Stops, yes, stderr) {
			return exitFail
		}
		a.Stops = ans.head.Stops
	}
	ans, exit, err := sendReload(ctx, c, a, len(a.Stops) > 0)
	if code := printReload(stdout, stderr, a, ans, err); code != exitOK {
		return code
	}
	return exit
}

func sendReload(ctx context.Context, c *hostcall.Client, a hostcall.ConfigReloadArgs, confirmed bool) (reloadAnswer,
	int, error) {
	var ans reloadAnswer
	exit, err := c.Call(ctx, hostcall.CallConfigReload, a, confirmed, ans.item)
	return ans, exit, err
}

// confirmStops lists what the reload stops serving and reports whether the operator confirmed it: with yes, or with
// y on a terminal. Without a terminal there is nobody to ask: it refuses and names --yes.
func confirmStops(stops []string, yes bool, stderr io.Writer) bool {
	fmt.Fprintln(stderr, "The reload stops serving:")
	for _, s := range stops {
		fmt.Fprintln(stderr, "  "+printable(s))
	}
	if yes {
		return true
	}
	in, terminal := answerIn()
	if !terminal {
		fmt.Fprintln(stderr, "mirror config reload: no terminal to ask; pass --yes to reload without the question. "+
			"Nothing changed.")
		return false
	}
	fmt.Fprint(stderr, "Reload? [y/N] ")
	line, _ := bufio.NewReaderSize(io.LimitReader(in, 64), 64).ReadString('\n')
	if strings.EqualFold(strings.TrimSpace(line), "y") {
		return true
	}
	fmt.Fprintln(stderr, "mirror config reload: canceled; nothing changed. Pass --yes to reload without the question.")
	return false
}

// printReload prints the answer to the call a, or the error err of the call.
func printReload(stdout, stderr io.Writer, a hostcall.ConfigReloadArgs, ans reloadAnswer, err error) int {
	for _, w := range ans.head.Warnings {
		fmt.Fprintln(stderr, printable(w))
	}
	complete := ans.complete()
	var cerr *hostcall.Error
	switch {
	case errors.As(err, &cerr) && cerr.Code == hostcall.CodeRestartNeeded && complete:
		fmt.Fprintln(stdout, "restart needed")
		printChanges(stdout, ans.changes)
		printLines(stderr, cerr.Message)
		return hostcall.ExitRestart
	case err != nil:
		printLines(stderr, err.Error())
		return hostcall.Exit(err)
	case !complete:
		fmt.Fprintln(stderr, "mirror: mirror sent no complete answer")
		return exitFail
	}
	file := printable(ans.head.File)
	switch n := len(ans.changes); {
	case a.Check:
		fmt.Fprintf(stdout, "can reload %s: %s would change\n", file, keys(n))
	case n == 0:
		fmt.Fprintf(stdout, "reloaded %s: no change\n", file)
	default:
		fmt.Fprintf(stdout, "reloaded %s: %s changed\n", file, keys(n))
	}
	printChanges(stdout, ans.changes)
	if len(ans.head.Stops) > 0 {
		fmt.Fprintln(stdout, map[bool]string{true: "would stop serving:", false: "stopped serving:"}[a.Check])
		for _, stop := range ans.head.Stops {
			fmt.Fprintln(stdout, "  "+printable(stop))
		}
	}
	return exitOK
}

func keys(n int) string {
	if n == 1 {
		return "1 key"
	}
	return fmt.Sprintf("%d keys", n)
}

// printChanges writes one line per key: the key, the value in force, and the value of the file.
func printChanges(w io.Writer, changes []hostcall.ConfigChange) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, c := range changes {
		fmt.Fprintf(tw, "  %s\t%s\t-> %s\n", printable(c.Key), printable(c.Old), printable(c.New))
	}
	_ = tw.Flush()
}

// printLines writes a message of the server line by line, each with its control characters replaced, so a finding
// per line stays one line.
func printLines(w io.Writer, msg string) {
	for line := range strings.SplitSeq(msg, "\n") {
		fmt.Fprintln(w, printable(line))
	}
}
