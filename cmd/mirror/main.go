// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Command mirror is a security-first mirror for software dependencies.
package main

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"

	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/installer"
	"github.com/tobias-nawa/mirror/internal/store"
	"github.com/tobias-nawa/mirror/internal/updater"
)

// Set at build time with -ldflags "-X main.version=... -X main.commit=... -X main.sequence=...". sequence is the
// sequence number of the release manifest of this release (docs/concepts/15-updates.md); packager names the package
// manager of an operating system that built this binary, which then never updates itself.
var (
	version  = "dev"
	commit   = "unknown"
	sequence = "0"
	packager = ""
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
	"alert": runAlert, "cache": runCache, "blocked": runBlocked, "update": runUpdate,
}

// runUpdate runs mirror update check, which asks the running mirror, and mirror update, which installs.
func runUpdate(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "check" {
		return runUpdateCheck(args[1:], stdout, stderr)
	}
	// A broken number would let a lower sequence pass, so the command stops (fail closed).
	seq, err := strconv.ParseUint(sequence, 10, 63)
	if err != nil {
		fmt.Fprintf(stderr, "mirror update: the sequence number built into this program, %q, is not a number.\n",
			echoArg(sequence))
		return exitFail
	}
	return updateCommand(seq).Run(args, stdout, stderr)
}

// updateCommand is mirror update with the values of this build, the reader of the config file, and the schema of
// the database, which the updater package does not import.
func updateCommand(seq uint64) updater.Command {
	return updater.Command{Version: version, Sequence: seq, Packager: packager, Schema: store.SchemaVersion,
		Settings: updateSettings, Ask: func() (io.Reader, bool) { return answerIn() }}
}

// updateSettings reads the global cooldown and the database file of the config file at path.
func updateSettings(path string) (updater.Settings, error) {
	data, err := readFile(path)
	if err != nil {
		return updater.Settings{}, err
	}
	s, err := config.Load(path, data)
	if err != nil {
		return updater.Settings{}, err
	}
	cooldown := *config.Defaults().Policy.Cooldown
	if s.Policy.Cooldown != nil {
		cooldown = *s.Policy.Cooldown
	}
	return updater.Settings{Cooldown: cooldown, Database: s.Database.Path}, nil
}

// installCommand runs mirror install and mirror uninstall with the default config file and the code that writes
// the keys, which the installer package does not import (docs/concepts/06-architecture.md, Layer rules).
var installCommand = installer.Command{DefaultConfig: config.DefaultFile, NewKey: store.CreateKey,
	NewBlobKey: blob.CreateKey, Ask: func() (io.Reader, bool) { return answerIn() }}

func usage(w io.Writer) {
	fmt.Fprint(w, `Usage: mirror <command>

Commands:
  serve [--config <path>]   start the server; it stops on Ctrl-C or SIGTERM
  status [--config <path>] [--json] [--ready]
            the state of the running mirror; exit code 5 when it is not running, with
            --ready 4 when it runs but does not serve
  config    write, check, and show the config file ("mirror config help")
  certs     create a new CA for tls.names ("mirror certs help")
  token     create, list, rotate, and revoke machine tokens of the running mirror ("mirror token help")
  audit     export the audit log of the running mirror, filtered ("mirror audit help")
  session   list and end the login sessions of the running mirror ("mirror session help")
  install [--user] [--apply] [--yes]
            set mirror up as a service; without --apply it only shows the steps
  uninstall [--user] [--purge] [--apply] [--yes]
            remove the service; --purge also deletes the data; without --apply it only shows the steps
  update [--version <tag>] [--from <folder>] [--restore <backup>] [--skip-cooldown] [--wait <duration>] [--apply] [--yes]
            install a newer signed release and restart the service; without --apply it only shows the steps
  update check [--config <path>] [--now] [--json]
            what the running mirror found at its last daily check for a new version
  alert     list and acknowledge the alerts of the running mirror ("mirror alert help")
  cache     show the use of the cache of the running mirror ("mirror cache help")
  blocked   list the blocks that the running mirror recorded ("mirror blocked help")
  version   print the version, commit, Go version, and platform
  help      print this text

The config file is --config or, without it, the environment variable MIRROR_CONFIG.
`)
}
