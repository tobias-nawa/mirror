// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"github.com/tobias-nawa/mirror/internal/certs"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// runCerts runs `mirror certs <command>`.
func runCerts(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		certsUsage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "new-ca":
		return certsNewCA(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		certsUsage(stdout)
		return exitOK
	}
	fmt.Fprintf(stderr, "mirror certs: unknown command \"%s\"\n\n", echoArg(args[0]))
	certsUsage(stderr)
	return exitUsage
}

func certsUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: mirror certs <command>

Commands:
  new-ca [--config <path>] [--yes]
            create a new CA for tls.names, with mirror stopped; every client must trust the new ca.crt
`)
}

// certsNewCA runs `mirror certs new-ca`: a new CA for the tls.names of the config file, with mirror stopped. The
// name constraints of a CA cannot change, so a name outside them needs a new CA (decision 0073). Every client must
// trust the new CA certificate, so it runs only after y to the question on a terminal, or with --yes
// (docs/concepts/11-host-operation.md, Confirmation).
func certsNewCA(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("mirror certs new-ca", flag.ContinueOnError)
	flags.SetOutput(stderr)
	file := flags.String("config", "", "the config file `path`; default: $"+configEnv)
	yes := flags.Bool("yes", false, "create the new CA without the question")
	if code := parseFlags(flags, args, stderr); code >= 0 {
		return code
	}
	s := config.Defaults()
	if path := configPath(*file); path != "" {
		if s = loadFile(path, stderr); s == nil {
			return exitFail
		}
	}
	// A relative tls.ca_dir counts from the working directory, as for mirror serve (docs/use/config-reference.md).
	caDir := s.TLS.CADir
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if !stopped(ctx, clientFor(s), stderr) {
		return exitFail
	}
	names := strings.Join(s.TLS.Names, ", ")
	fmt.Fprintf(stderr, "The new CA may sign for %s and the names below them. Every client must trust the new "+
		"ca.crt; the old CA files move to a folder old-<time> in %s.\n", printable(names), printable(caDir))
	if !*yes && !confirmNewCA(stderr) {
		return exitFail
	}
	ca, kept, err := certs.Replace(caDir, s.TLS.Names, certs.Options{})
	if err != nil {
		fmt.Fprintln(stderr, "mirror certs new-ca:", err)
		return exitFail
	}
	fmt.Fprintf(stdout, "created a new CA for %s\n", printable(names))
	fmt.Fprintf(stdout, "CA certificate: %s\n", printable(ca.CertPath()))
	fmt.Fprintf(stdout, "SHA-256 fingerprint: %s\n", ca.Fingerprint())
	if kept != "" {
		fmt.Fprintf(stdout, "old CA files: %s\n", printable(filepath.Join(caDir, kept)))
	}
	return exitOK
}

// stopped reports whether mirror is not running on the local socket of c. A running mirror holds the old CA in
// memory and would keep signing with it, so the new CA waits for a stop. When the answer is unclear, it refuses.
func stopped(ctx context.Context, c *hostcall.Client, stderr io.Writer) bool {
	_, err := c.Call(ctx, hostcall.CallStatus, nil, false, func(json.RawMessage) error { return nil })
	var nr *hostcall.NotRunningError
	switch {
	case errors.As(err, &nr):
		return true
	case err == nil:
		fmt.Fprintln(stderr, "mirror certs new-ca: mirror is running; stop it, then run the command again. "+
			"Nothing changed.")
	default:
		fmt.Fprintf(stderr, "mirror certs new-ca: cannot tell whether mirror is running: %s. Nothing changed.\n",
			printable(err.Error()))
	}
	return false
}

// confirmNewCA asks the operator on the terminal and reports whether the answer is y. Without a terminal there is
// nobody to ask: it refuses and names --yes.
func confirmNewCA(stderr io.Writer) bool {
	in, terminal := answerIn()
	if !terminal {
		fmt.Fprintln(stderr, "mirror certs new-ca: no terminal to ask; pass --yes to create the CA without the "+
			"question. Nothing changed.")
		return false
	}
	fmt.Fprint(stderr, "Create a new CA? [y/N] ")
	line, _ := bufio.NewReaderSize(io.LimitReader(in, 64), 64).ReadString('\n')
	if strings.EqualFold(strings.TrimSpace(line), "y") {
		return true
	}
	fmt.Fprintln(stderr, "mirror certs new-ca: canceled; nothing changed. Pass --yes to create the CA without the "+
		"question.")
	return false
}
