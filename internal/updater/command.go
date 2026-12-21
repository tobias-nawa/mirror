// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package updater runs `mirror update`: it finds the installation of mirror install, fetches and checks a signed
// release, swaps the program, restarts the service, and takes the way back when the new version does not start
// (docs/concepts/15-updates.md). The package installer makes every change and runs every program.
package updater

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/installer"
	"github.com/tobias-nawa/mirror/internal/release"
	"github.com/tobias-nawa/mirror/internal/releasefiles"
)

// Exit codes of docs/concepts/15-updates.md, Messages and exit codes.
const (
	exitOK       = 0
	exitFail     = 1
	exitUsage    = 2
	exitCooldown = 4
)

// defaultWait is how long the update waits for the new version to answer: a migration of a large database takes
// time.
const defaultWait = 5 * time.Minute

// Settings are the values of the config file that the update reads.
type Settings struct {
	// Cooldown is the global policy.cooldown.
	Cooldown time.Duration
	// Database is the database file, next to which the new version writes its backup before a migration.
	Database string
}

// Command runs `mirror update`. The command line gives it the values of the build and the code that reads the
// config file and the schema of the database, which this package does not import.
type Command struct {
	// Version is the version of the running program; Sequence is the sequence number of its release manifest.
	Version  string
	Sequence uint64
	// Packager names the package manager that built the program; such a program never updates itself.
	Packager string
	// Schema returns the newest schema version of the database that the running program knows.
	Schema func() (int, error)
	// Settings reads the config file at a path.
	Settings func(path string) (Settings, error)
	// Ask returns the input that answers a question, and whether it is a terminal.
	Ask func() (io.Reader, bool)

	// The parts below are the real system unless a test of this package sets them.
	machine func() (installer.Machine, error)
	check   func(release.Input, release.State, release.Request) (release.Result, error)
	online  func(tag string) (releasefiles.Source, error)
	now     func() time.Time
	sleep   func(time.Duration)
	// member reports whether this node is a member of a cluster.
	//
	// TODO(#110): read the membership when cluster mode exists; until then every node is alone.
	member func() bool
}

// newClient is the client of the release page; a test replaces it.
var newClient = func() (releasefiles.Doer, error) { return releasefiles.NewClient() }

// options are the flags of one run.
type options struct {
	version, from, restore  string
	skipCooldown, apply, ok bool
	wait                    time.Duration
}

// Run runs `mirror update` with the arguments after "update".
func (c Command) Run(args []string, stdout, stderr io.Writer) int {
	o, code := parseFlags(args, stderr)
	if code >= 0 {
		return code
	}
	c = c.withDefaults()
	u := &run{c: c, o: o, out: stdout, errw: stderr}
	return u.main(context.Background())
}

func parseFlags(args []string, stderr io.Writer) (options, int) {
	set := flag.NewFlagSet("mirror update", flag.ContinueOnError)
	set.SetOutput(stderr)
	var o options
	set.StringVar(&o.version, "version", "", "install this `tag`; it may be older than the newest release")
	set.StringVar(&o.from, "from", "", "read the release from this `folder` instead of the internet")
	set.StringVar(&o.restore, "restore", "", "restore this `backup` of the database for an older schema")
	set.BoolVar(&o.skipCooldown, "skip-cooldown", false, "install before the cooldown of the release passed")
	set.DurationVar(&o.wait, "wait", defaultWait, "how long to wait for the new version to answer")
	set.BoolVar(&o.apply, "apply", false, "make the changes; without it the command only shows them")
	set.BoolVar(&o.ok, "yes", false, "answer every question with yes")
	err := set.Parse(args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return options{}, exitOK
	case err != nil:
		return options{}, exitUsage
	case set.NArg() > 0:
		fmt.Fprintf(stderr, "mirror update: unexpected argument %q.\n", printable(set.Arg(0)))
		return options{}, exitUsage
	case o.wait <= 0:
		fmt.Fprintln(stderr, "mirror update: --wait must be longer than 0.")
		return options{}, exitUsage
	}
	if o.version != "" {
		if err := release.CheckTag(o.version); err != nil {
			fmt.Fprintf(stderr, "mirror update: --version: %v\n", err)
			return options{}, exitUsage
		}
	}
	return o, -1
}

func (c Command) withDefaults() Command {
	if c.machine == nil {
		c.machine = installer.CurrentMachine
	}
	if c.check == nil {
		c.check = release.Check
	}
	if c.online == nil {
		c.online = func(tag string) (releasefiles.Source, error) {
			client, err := newClient()
			if err != nil {
				return nil, err
			}
			return releasefiles.Online{Client: client, Base: releasefiles.BaseURL, Tag: tag}, nil
		}
	}
	if c.now == nil {
		c.now = time.Now
	}
	if c.sleep == nil {
		c.sleep = time.Sleep
	}
	if c.member == nil {
		c.member = func() bool { return false }
	}
	return c
}

// failf prints a refusal and returns exit code 1.
func (u *run) failf(format string, args ...any) int {
	fmt.Fprintf(u.errw, "mirror update: "+format+"\n", args...)
	return exitFail
}

// confirm asks a question on the terminal; --yes answers it when byYes is set. Without a terminal there is nobody
// to ask: it refuses and names --yes, or --version for a question that --yes does not answer.
func (u *run) confirm(question string, byYes bool) bool {
	if u.o.ok && byYes {
		return true
	}
	var in io.Reader
	tty := false
	if u.c.Ask != nil {
		in, tty = u.c.Ask()
	}
	switch {
	case (!tty || in == nil) && byYes:
		fmt.Fprintf(u.errw, "mirror update: %s? There is no terminal to ask; run it again with --yes. Nothing "+
			"was changed.\n", question)
		return false
	case !tty || in == nil:
		fmt.Fprintf(u.errw, "mirror update: %s? There is no terminal to ask, and --yes does not answer this "+
			"question; name the release with --version <tag>. Nothing was changed.\n", question)
		return false
	}
	fmt.Fprintf(u.errw, "%s? [y/N] ", question)
	line, _ := bufio.NewReader(io.LimitReader(in, 64)).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(line)); a == "y" || a == "yes" {
		return true
	}
	fmt.Fprintln(u.errw, "mirror update: not confirmed. Nothing was changed.")
	return false
}
