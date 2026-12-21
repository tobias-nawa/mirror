// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Command mirror is a security-first mirror for software dependencies.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/feed"
	"github.com/tobias-nawa/mirror/internal/hostapi"
	"github.com/tobias-nawa/mirror/internal/installer"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// Set at build time with -ldflags "-X main.version=... -X main.commit=...".
var (
	version = "dev"
	commit  = "unknown"
)

// Exit codes of the command line.
const (
	exitOK    = 0
	exitFail  = 1 // the config is invalid, or the command could not do what was asked
	exitUsage = 2 // the code of the flag package for a wrong flag
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes one command and returns the process exit code. It takes its streams as parameters so tests can call it.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "version", "--version":
		fmt.Fprintf(stdout, "mirror %s (%s) %s %s/%s\n", version, commit, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return exitOK
	case "help", "-h", "--help":
		usage(stdout)
		return exitOK
	}
	if cmd, ok := commands[args[0]]; ok {
		return cmd(args[1:], stdout, stderr)
	}
	fmt.Fprintf(stderr, "mirror: unknown command \"%s\"\n\n", echoArg(args[0]))
	usage(stderr)
	return exitUsage
}

// commands are the commands that take their arguments and the two output streams.
var commands = map[string]func(args []string, stdout, stderr io.Writer) int{
	"config": runConfig, "certs": runCerts, "serve": runServe, "status": runStatus, "token": runToken,
	"audit": runAudit, "session": runSession, "install": installCommand.Install, "uninstall": installCommand.Uninstall,
	"alert": runAlert, "cache": runCache, "blocked": runBlocked,
}

// installCommand runs mirror install and mirror uninstall with the default config file and the code that writes
// the keys, which the installer package does not import (docs/concepts/06-architecture.md, Layer rules).
var installCommand = installer.Command{DefaultConfig: config.DefaultFile, NewKey: store.CreateKey,
	NewBlobKey: blob.CreateKey, Ask: func() (io.Reader, bool) { return answerIn() }}

func usage(w io.Writer) {
	fmt.Fprint(w, `Usage: mirror <command>

Commands:
  serve [--config <path>]   start the server; it stops on Ctrl-C or SIGTERM
  status [--config <path>] [--json]
            the state of the running mirror; exit code 5 when it is not running
  config    write, check, and show the config file ("mirror config help")
  certs     create a new CA for tls.names ("mirror certs help")
  token     create, list, rotate, and revoke machine tokens of the running mirror ("mirror token help")
  audit     export the audit log of the running mirror, filtered ("mirror audit help")
  session   list and end the login sessions of the running mirror ("mirror session help")
  install [--user] [--apply] [--yes]
            set mirror up as a service; without --apply it only shows the steps
  uninstall [--user] [--purge] [--apply] [--yes]
            remove the service; --purge also deletes the data; without --apply it only shows the steps
  alert     list and acknowledge the alerts of the running mirror ("mirror alert help")
  cache     show the use of the cache of the running mirror ("mirror cache help")
  blocked   list the blocks that the running mirror recorded ("mirror blocked help")
  version   print the version, commit, Go version, and platform
  help      print this text

The config file is --config or, without it, the environment variable MIRROR_CONFIG.
`)
}

// shutdownTimeout bounds how long a stop waits for the requests in progress before it closes their connections. It
// stays below the 90 seconds that systemd waits before it kills a service (DefaultTimeoutStopSec in
// systemd-system.conf(5)), so the database and the storage folder are closed in order.
const shutdownTimeout = 30 * time.Second

// errReported means the cause was printed already, finding by finding.
var errReported = errors.New("reported")

// startOptions replace parts of the start in tests. The zero value is the start of the command.
type startOptions struct {
	// feed replaces the malware feed of the database and its updater. Nil means the feed of the database.
	feed service.Feed
	// feedClient and feedURL replace the client and the address of the OSV export.
	feedClient feed.Doer
	feedURL    string
	// upstreams replaces the upstream client of each mirror. Tests use it: their upstreams listen on loopback,
	// which the upstream client refuses.
	upstreams map[string]service.Doer
	// anyPort lets the system pick the port of every listener, so tests never collide.
	anyPort bool
	// noLocal leaves the local socket closed. Tests that do not call it use it: the checks of the socket folder
	// refuse a temporary folder below /tmp, which every account can write.
	noLocal bool
	// localCalls adds calls to the local socket, such as one that holds its connection open.
	localCalls map[string]hostapi.Call
	// started is called once every port listens.
	started func(*node)
}

// runServe runs `mirror serve`.
func runServe(args []string, _, stderr io.Writer) int {
	flags := newFlagSet("mirror serve", stderr)
	file := flags.String("config", "", "the config file `path`; default: $"+configEnv)
	if code := parseFlags(flags, args, stderr); code >= 0 {
		return code
	}
	// Under the service manager of Windows the error output goes to the event log.
	if code, ok := installer.RunAsService(func(ctx context.Context, log io.Writer) int {
		return serve(ctx, configPath(*file), log, startOptions{})
	}, stderr); ok {
		return code
	}
	// SIGTERM is what a service manager sends; on Windows Go delivers the console close and shutdown events as
	// SIGTERM, and Ctrl-C as os.Interrupt (https://pkg.go.dev/os/signal#hdr-Windows).
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// After the first signal a second one ends the process at once.
	context.AfterFunc(ctx, stop)
	return serve(ctx, configPath(*file), stderr, startOptions{})
}

// serve starts mirror, serves until ctx ends, and stops it. It returns the exit code.
func serve(ctx context.Context, path string, stderr io.Writer, opts startOptions) int {
	n, err := start(path, stderr, opts)
	if err != nil {
		if !errors.Is(err, errReported) {
			fmt.Fprintf(stderr, "mirror serve: %v\n", err)
		}
		return exitFail
	}
	if opts.started != nil {
		opts.started(n)
	}
	<-ctx.Done()
	n.log.Info("stopping: the ports close, requests in progress may finish", "deadline", shutdownTimeout)
	sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := n.shutdown(sctx); err != nil {
		n.log.Error("the stop was not clean", "error", err)
		return exitFail
	}
	n.log.Info("stopped")
	return exitOK
}
