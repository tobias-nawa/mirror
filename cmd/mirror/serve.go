// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/tobias-nawa/mirror/internal/feed"
	"github.com/tobias-nawa/mirror/internal/hostapi"
	"github.com/tobias-nawa/mirror/internal/installer"
	"github.com/tobias-nawa/mirror/internal/releasefiles"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/updatecheck"
)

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
	// updatedDir replaces the data folder of the installation, where the start reads the file updated.
	updatedDir string
	// updateSource and updateCheck replace the release page and the release keys of the daily update check.
	updateSource releasefiles.Source
	updateCheck  updatecheck.CheckFunc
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
