// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Command mirror is a security-first mirror for software dependencies.
package main

import (
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/installer"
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
	case "config":
		return runConfig(args[1:], stdout, stderr)
	case "certs":
		return runCerts(args[1:], stdout, stderr)
	case "serve":
		return runServe(args[1:], stdout, stderr)
	case "status":
		return runStatus(args[1:], stdout, stderr)
	case "token":
		return runToken(args[1:], stdout, stderr)
	case "audit":
		return runAudit(args[1:], stdout, stderr)
	case "session":
		return runSession(args[1:], stdout, stderr)
	case "install":
		return installCommand.Install(args[1:], stdout, stderr)
	case "uninstall":
		return installCommand.Uninstall(args[1:], stdout, stderr)
	case "alert":
		return runAlert(args[1:], stdout, stderr)
	case "cache":
		return runCache(args[1:], stdout, stderr)
	case "blocked":
		return runBlocked(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		usage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "mirror: unknown command \"%s\"\n\n", echoArg(args[0]))
		usage(stderr)
		return exitUsage
	}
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
