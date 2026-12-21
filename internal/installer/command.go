// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Exit codes of the commands, the same as every other command of mirror (docs/concepts/11-host-operation.md).
const (
	exitOK    = 0
	exitFail  = 1
	exitUsage = 2
)

// Command runs `mirror install` and `mirror uninstall`. The command line gives it what the installer must not import
// itself: the default config file and the code that writes the keys.
type Command struct {
	// DefaultConfig is the commented default config file of `mirror config init`.
	DefaultConfig string
	// NewKey writes a new database key file at a path; NewBlobKey writes the key file of encrypted blobs.
	NewKey, NewBlobKey func(path string) error
	// Ask returns the input that answers a question, and whether it is a terminal.
	Ask func() (io.Reader, bool)
}

// currentSystem is what the commands read from the running system. A variable, so a test can install into a
// temporary folder.
var currentSystem = realSystem

// target is the system, the host, and the rights of the account that runs the installer.
type target struct {
	goos  string
	paths SystemPaths
	host  Host
	// exe is the running program, which the installer copies.
	exe string
	// privileged is true for root on Linux and macOS and for an elevated administrator on Windows.
	privileged bool
}

func realSystem(c Command) (target, error) {
	paths, err := systemPaths()
	if err != nil {
		return target{}, err
	}
	exe, err := runningProgram()
	if err != nil {
		return target{}, err
	}
	h := NewOSHost(c.NewKey, runEnv())
	h.NewBlobKey = c.NewBlobKey
	return target{goos: runtime.GOOS, paths: paths, host: h, exe: exe, privileged: privileged()}, nil
}

// runningProgram is the path of the running program, links resolved.
func runningProgram() (string, error) {
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return "", fmt.Errorf("cannot find the running program: %w", err)
	}
	return exe, nil
}

// runEnv is the environment of the programs the installer runs: a fixed search path and the C locale, so their
// messages are the same everywhere, and for systemctl --user the two variables that find the manager of the user.
func runEnv() []string {
	env := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	for _, k := range []string{"XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// prepare parses the flags that install and uninstall share and returns the layout. It returns -1 to go on, or the
// exit code.
func (c Command) prepare(set *flag.FlagSet, args []string, userFlag *bool, stderr io.Writer) (Layout, target, int) {
	err := set.Parse(args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return Layout{}, target{}, exitOK
	case err != nil:
		return Layout{}, target{}, exitUsage
	case set.NArg() > 0:
		fmt.Fprintf(stderr, "%s: unexpected argument %q.\n", set.Name(), printable(set.Arg(0)))
		return Layout{}, target{}, exitUsage
	}
	user := *userFlag
	t, err := currentSystem(c)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", set.Name(), err)
		return Layout{}, target{}, exitFail
	}
	var mode Mode
	switch t.goos {
	case "linux":
		mode = LinuxSystem
		if user {
			mode = LinuxUser
		}
	case "darwin":
		mode = Darwin
	case "windows":
		mode = Windows
	default:
		fmt.Fprintf(stderr, "%s: mirror installs as a service on Linux, macOS, and Windows, not on %s. Run mirror "+
			"serve with the service manager of the system.\n", set.Name(), t.goos)
		return Layout{}, target{}, exitFail
	}
	if user && mode != LinuxUser {
		fmt.Fprintf(stderr, "%s: --user is for Linux only.\n", set.Name())
		return Layout{}, target{}, exitUsage
	}
	l, err := NewLayout(mode, t.paths)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", set.Name(), err)
		return Layout{}, target{}, exitFail
	}
	return l, t, -1
}

// Install runs `mirror install`: a dry run, or with --apply the changes.
func (c Command) Install(args []string, stdout, stderr io.Writer) int {
	set := flag.NewFlagSet("mirror install", flag.ContinueOnError)
	set.SetOutput(stderr)
	apply := set.Bool("apply", false, "make the changes; without it the command only shows them")
	yes := set.Bool("yes", false, "create the accounts without the question")
	user := set.Bool("user", false, "Linux: install a service of your own account, without root")
	l, t, code := c.prepare(set, args, user, stderr)
	if code >= 0 {
		return code
	}
	plan, err := Install(l, t.host, Options{Executable: t.exe, DefaultConfig: c.DefaultConfig})
	if err != nil {
		fmt.Fprintf(stderr, "mirror install: %v\n", err)
		return exitFail
	}
	return c.runPlan(plan, t, *apply, *yes, stdout, stderr)
}

// Uninstall runs `mirror uninstall`: a dry run, or with --apply the removal. Data stays without --purge.
func (c Command) Uninstall(args []string, stdout, stderr io.Writer) int {
	set := flag.NewFlagSet("mirror uninstall", flag.ContinueOnError)
	set.SetOutput(stderr)
	apply := set.Bool("apply", false, "make the changes; without it the command only shows them")
	yes := set.Bool("yes", false, "delete the data of --purge without the question")
	purge := set.Bool("purge", false, "also delete the config file, the keys, the database, the cache, and the "+
		"accounts")
	user := set.Bool("user", false, "Linux: remove the service of your own account")
	l, t, code := c.prepare(set, args, user, stderr)
	if code >= 0 {
		return code
	}
	plan, err := Uninstall(l, t.host, *purge, t.exe)
	if err != nil {
		fmt.Fprintf(stderr, "mirror uninstall: %v\n", err)
		return exitFail
	}
	return c.runPlan(plan, t, *apply, *yes, stdout, stderr)
}

// runPlan prints the plan and, with apply, checks the rights, asks the questions, and makes the changes.
func (c Command) runPlan(plan Plan, t target, apply, yes bool, stdout, stderr io.Writer) int {
	plan.Print(stdout)
	if !apply {
		fmt.Fprintf(stdout, "\nDry run: nothing changed. Run %s --apply to make these changes.\n", plan.Title)
		return exitOK
	}
	needRoot := plan.Mode != LinuxUser
	switch {
	case needRoot && !t.privileged && plan.Mode == Windows:
		fmt.Fprintf(stderr, "%s: run it in a terminal that runs as administrator. Nothing changed.\n", plan.Title)
		return exitFail
	case needRoot && !t.privileged:
		fmt.Fprintf(stderr, "%s: run it as root, for example with sudo. Nothing changed.\n", plan.Title)
		return exitFail
	case !plan.Changes():
		fmt.Fprintln(stdout, "\nNothing to change.")
		return exitOK
	}
	for _, q := range plan.Questions {
		if !yes && !c.confirm(plan.Title, q, stderr) {
			return exitFail
		}
	}
	fmt.Fprintln(stdout)
	if err := plan.Apply(t.host, stdout); err != nil {
		fmt.Fprintf(stderr, "%s: %s\nThe steps marked done are in place. Fix the cause and run the command "+
			"again; it keeps what is done.\n", plan.Title, printable(err.Error()))
		return exitFail
	}
	return exitOK
}

// confirm asks the question on the terminal. Without a terminal there is nobody to ask: it refuses and names --yes,
// and nothing changes.
func (c Command) confirm(title, question string, stderr io.Writer) bool {
	in, terminal := c.Ask()
	if !terminal {
		fmt.Fprintf(stderr, "%s: no terminal to ask whether to %s. Pass --yes with --apply. Nothing changed.\n",
			title, question)
		return false
	}
	fmt.Fprintf(stderr, "%s%s? [y/N] ", strings.ToUpper(question[:1]), question[1:])
	line, _ := bufio.NewReaderSize(io.LimitReader(in, 64), 64).ReadString('\n')
	if strings.EqualFold(strings.TrimSpace(line), "y") {
		return true
	}
	fmt.Fprintf(stderr, "%s: canceled; nothing changed.\n", title)
	return false
}

// printable replaces control characters, so text from a program or the system cannot steer the terminal.
func printable(s string) string {
	var t tailBuffer
	_, _ = t.Write([]byte(s))
	return t.String()
}
