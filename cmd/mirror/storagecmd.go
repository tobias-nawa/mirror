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
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
)

// runStorage runs `mirror storage <command>`.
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
            write a new key of encrypted blobs, with mirror stopped; the encrypted blobs move to quarantine and
            are fetched again. Asks first; --yes skips the question.

The file is --config or, without it, the environment variable MIRROR_CONFIG.
`)
}

// storageReplaceKey replaces the key of encrypted blobs (docs/concepts/11-host-operation.md, Replace the key of
// encrypted blobs). It runs with mirror stopped: it holds the lock of the storage folder for its whole run, so
// mirror cannot start during it. It writes keyReplacedFile before it changes a file, so the next start logs the
// replacement also after a run that stopped half way.
func storageReplaceKey(args []string, stdout, stderr io.Writer) int {
	set := flag.NewFlagSet("mirror storage replace-key", flag.ContinueOnError)
	set.SetOutput(stderr)
	file := set.String("config", "", "the config file `path`; default: $"+configEnv)
	yes := set.Bool("yes", false, "replace the key without the question")
	if code := parseFlags(set, args, stderr); code >= 0 {
		return code
	}
	s, err := replaceSettings(configPath(*file))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitFail
	}
	p, err := resolvePaths(s)
	if err != nil {
		fmt.Fprintln(stderr, "mirror storage replace-key:", err)
		return exitFail
	}
	if !*yes && !confirmReplaceKey(stderr) {
		return exitFail
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	moved, err := replaceKey(ctx, p)
	if err != nil {
		fmt.Fprintln(stderr, "mirror storage replace-key:", err)
		return exitFail
	}
	fmt.Fprintf(stdout, "replaced %s; moved %d encrypted blobs to quarantine, mirror fetches them again\n",
		blob.KeyFileName, moved)
	return exitOK
}

// replaceSettings reads the config file without the checks of the key files, which fail for the lost or wrong key
// that the command replaces. Without a file it uses the built-in defaults, as mirror serve does.
func replaceSettings(path string) (*config.Settings, error) {
	if path == "" {
		return config.Defaults(), nil
	}
	data, err := readFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: cannot read the config file: %v", path, err)
	}
	return config.Load(path, data)
}

// replaceKey takes the lock of the storage folder, writes keyReplacedFile, replaces the key, and writes the file
// again with the count and the end of the run. A run after one that stopped half way keeps the time and the actor
// of the first and adds its count.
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
	for _, dir := range []string{filepath.Dir(p.database), filepath.Dir(p.keyFile)} {
		if err := ensureFolder(dir); err != nil {
			return 0, err
		}
	}
	marker := filepath.Join(filepath.Dir(p.database), keyReplacedFile)
	m, found, err := readKeyReplaced(marker)
	if err != nil || !found {
		m = keyReplaced{time: time.Now(), actor: actorOf(user.Current)}
	}
	m.complete = false
	if err := writeKeyReplaced(marker, m); err != nil {
		return 0, err
	}
	n, err := r.Replace(ctx, blobKeyPath(p))
	m.moved += int64(n)
	m.complete = err == nil
	return m.moved, errors.Join(err, writeKeyReplaced(marker, m))
}

// actorOf is the actor of the entry: the operating system account that runs the command, as the local socket names
// its caller (decision 0034), or local:unknown when the system does not say.
func actorOf(current func() (*user.User, error)) string {
	u, err := current()
	if err != nil || u.Uid == "" {
		return "local:unknown"
	}
	a := audit.Local(u.Username, u.Uid).String()
	if _, err := audit.ParseActor(a); err != nil || len(a) > maxActorText {
		return "local:unknown"
	}
	return a
}

// confirmReplaceKey asks the operator on the terminal and reports whether the answer is y. Without a terminal there
// is nobody to ask: it refuses and names --yes.
func confirmReplaceKey(stderr io.Writer) bool {
	in, terminal := answerIn()
	if !terminal {
		fmt.Fprintln(stderr, "mirror storage replace-key: no terminal to ask; pass --yes to replace the key "+
			"without the question")
		return false
	}
	fmt.Fprint(stderr, "Replace the key of encrypted blobs? Every encrypted blob moves to quarantine and is "+
		"fetched again from its upstream. [y/N] ")
	line, _ := bufio.NewReaderSize(io.LimitReader(in, 64), 64).ReadString('\n')
	if strings.EqualFold(strings.TrimSpace(line), "y") {
		return true
	}
	fmt.Fprintln(stderr, "mirror storage replace-key: canceled; nothing changed. Pass --yes to replace the key "+
		"without the question.")
	return false
}
