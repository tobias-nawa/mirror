// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/feed"
	"github.com/tobias-nawa/mirror/internal/fileperm"
	"github.com/tobias-nawa/mirror/internal/hostapi"
	"github.com/tobias-nawa/mirror/internal/installer"
	"github.com/tobias-nawa/mirror/internal/service"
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

// runStorage runs `mirror storage <command>`, which like serve works on the files of the node itself.
func runStorage(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		storageUsage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "replace-key":
		return storageReplaceKey(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		storageUsage(stdout)
		return exitOK
	}
	fmt.Fprintf(stderr, "mirror: unknown command \"storage %s\"\n\n", echoArg(args[0]))
	storageUsage(stderr)
	return exitUsage
}

func storageUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: mirror storage <command>

Commands:
  replace-key [--config <path>] [--yes]
            write a new key of encrypted blobs, with mirror stopped; the encrypted blobs are deleted and
            fetched again. Asks first; --yes skips the question.

The file is --config or, without it, the environment variable MIRROR_CONFIG.
`)
}

// storageReplaceKey replaces the key of encrypted blobs (docs/concepts/11-host-operation.md, Replace the key of
// encrypted blobs). It runs with mirror stopped, as the account that owns the storage folder: it holds the lock of
// the folder for its whole run, so mirror cannot start during it.
func storageReplaceKey(args []string, stdout, stderr io.Writer) int {
	set := flag.NewFlagSet("mirror storage replace-key", flag.ContinueOnError)
	set.SetOutput(stderr)
	file := set.String("config", "", "the config file `path`; default: $"+configEnv)
	yes := set.Bool("yes", false, "replace the key without the question")
	if code := parseFlags(set, args, stderr); code >= 0 {
		return code
	}
	p, err := replacePaths(configPath(*file))
	if err == nil {
		err = ownsStorage(p.storage)
	}
	if err != nil {
		fmt.Fprintln(stderr, "mirror storage replace-key:", err)
		return exitFail
	}
	if !*yes && !confirmReplaceKey(p, stderr) {
		return exitFail
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	removed, err := replaceKey(ctx, p)
	if err != nil {
		fmt.Fprintln(stderr, "mirror storage replace-key:", err)
		return exitFail
	}
	fmt.Fprintf(stdout, "replaced %s; deleted %d encrypted blobs, mirror fetches them again\n", blob.KeyFileName,
		removed)
	return exitOK
}

// replacePaths reads the config file without the checks of the key files, which fail for the lost or wrong key
// that the command replaces, and returns its paths. Without a file it uses the built-in defaults, as serve does.
func replacePaths(path string) (dataPaths, error) {
	s := config.Defaults()
	if path != "" {
		data, err := readFile(path)
		if err != nil {
			return dataPaths{}, fmt.Errorf("%s: cannot read the config file: %v", path, err)
		}
		if s, err = config.Load(path, data); err != nil {
			return dataPaths{}, err
		}
	}
	return resolvePaths(s)
}

// ownsStorage refuses a storage folder that the account running the command does not own, or that others can open:
// a key written by another account is a key that mirror cannot read, or one that the service user does not own.
// A folder that does not exist yet is created by the command for this account.
func ownsStorage(dir string) error {
	f, err := os.Open(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("cannot open the storage folder %s: %w", dir, pathless(err))
	}
	defer f.Close()
	var pe *fileperm.Error
	switch err := fileperm.CheckDir(f); {
	case errors.As(err, &pe) && pe.Owner:
		return fmt.Errorf("the storage folder %s belongs to another account: %w. Run the command as the account "+
			"that mirror runs as; nothing changed", dir, err)
	case err != nil:
		return fmt.Errorf("the storage folder %s: %w; nothing changed", dir, err)
	}
	return nil
}

// replaceKey takes the lock of the storage folder and replaces the key with a record of the run for the next start.
func replaceKey(ctx context.Context, p dataPaths) (int64, error) {
	if err := ensureFolder(filepath.Dir(p.storage)); err != nil {
		return 0, fmt.Errorf("storage.dir: %w", err)
	}
	r, err := blob.OpenKeyReplacer(p.storage)
	if errors.Is(err, blob.ErrLocked) {
		return 0, errors.New("mirror runs with this storage folder. Stop it first; nothing changed")
	}
	if err != nil {
		return 0, err
	}
	defer func() { _ = r.Close() }()
	if err := ensureFolder(filepath.Dir(p.keyFile)); err != nil {
		return 0, err
	}
	m, err := r.Replace(ctx, blobKeyPath(p), actorOf(user.Current), time.Now())
	if errors.Is(err, blob.ErrReplacementNotLogged) {
		return 0, fmt.Errorf("%w: start mirror once, which logs it, then run the command again; nothing changed",
			err)
	}
	if errors.Is(err, blob.ErrReplacedDamaged) {
		return 0, fmt.Errorf("%w. %s; nothing changed", err, msgReplacedDamaged)
	}
	return m.Removed, err
}

// actorOf is the actor of the entry: the operating system account that runs the command, as the local socket names
// its caller (decision 0034), or local:unknown when the system does not say.
func actorOf(current func() (*user.User, error)) string {
	u, err := current()
	if err != nil || u.Uid == "" {
		return "local:unknown"
	}
	a := audit.Local(u.Username, u.Uid).String()
	if _, err := audit.ParseActor(a); err != nil || len(a) > blob.MaxActor {
		return "local:unknown"
	}
	return a
}

// confirmReplaceKey asks the operator on the terminal and reports whether the answer is y. The question names the
// storage folder and the key file. Without a terminal there is nobody to ask: it refuses and names --yes.
func confirmReplaceKey(p dataPaths, stderr io.Writer) bool {
	in, terminal := answerIn()
	if !terminal {
		fmt.Fprintln(stderr, "mirror storage replace-key: no terminal to ask; pass --yes to replace the key "+
			"without the question")
		return false
	}
	fmt.Fprintf(stderr, "Replace %s for the storage folder %s? Every encrypted blob is deleted and fetched again "+
		"from its upstream. [y/N] ", blobKeyPath(p), p.storage)
	line, _ := bufio.NewReaderSize(io.LimitReader(in, 64), 64).ReadString('\n')
	if strings.EqualFold(strings.TrimSpace(line), "y") {
		return true
	}
	fmt.Fprintln(stderr, "mirror storage replace-key: canceled; nothing changed. Pass --yes to replace the key "+
		"without the question.")
	return false
}
