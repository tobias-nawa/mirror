// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/fileperm"
	"github.com/tobias-nawa/mirror/internal/service"
)

// configEnv names the config file when --config is not given (docs/concepts/07-configuration.md). mirror looks in no
// other place, so a file left in some folder cannot change the policy.
const configEnv = "MIRROR_CONFIG"

// runConfig runs `mirror config <command>`.
func runConfig(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		configUsage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "init":
		return configInit(args[1:], stdout, stderr)
	case "check":
		return configCheck(args[1:], stdout, stderr)
	case "show":
		return configShow(args[1:], stdout, stderr)
	case "reload":
		return configReload(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		configUsage(stdout)
		return exitOK
	}
	fmt.Fprintf(stderr, "mirror: unknown command \"config %s\"\n\n", echoArg(args[0]))
	configUsage(stderr)
	return exitUsage
}

func configUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: mirror config <command>

Commands:
  init [--output <path>]                 write the commented default config file; without --output to stdout
  check [--config <path>] [--skip-secrets]  check the config file, start nothing
  show [--config <path>]                 print every setting in force, with "file" or "default"
  reload [--config <path>] [--check] [--yes]
                                         apply a changed file to the running mirror; --check changes nothing;
                                         asks first when the reload stops serving something, --yes skips the question

The file is --config or, without it, the environment variable MIRROR_CONFIG.
`)
}

// newFlags returns a flag set that reports a wrong flag on stderr; the caller returns exitUsage for it.
func newFlags(name string, stderr io.Writer) *flag.FlagSet {
	return newFlagSet("mirror config "+name, stderr)
}

// parseFlags parses args and refuses arguments after the flags. It returns -1 to go on, or the exit code: 0 after
// -h printed the help, exitUsage after it printed what is wrong.
func parseFlags(set *flag.FlagSet, args []string, stderr io.Writer) int {
	err := parseQuiet(set, args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return exitOK
	case err != nil:
		return exitUsage
	case set.NArg() > 0:
		// The argument is not shown: it may be a secret pasted in the wrong place.
		fmt.Fprintf(stderr, "%s: unexpected argument (not shown). Name the file with a flag.\n", set.Name())
		return exitUsage
	}
	return -1
}

func configInit(args []string, stdout, stderr io.Writer) int {
	flags := newFlags("init", stderr)
	output := flags.String("output", "", "write the file to this `path`; it must not exist")
	if code := parseFlags(flags, args, stderr); code >= 0 {
		return code
	}
	if *output == "" {
		fmt.Fprint(stdout, config.DefaultFile)
		return exitOK
	}
	err := writeNew(*output, func(w io.Writer) error {
		_, err := io.WriteString(w, config.DefaultFile)
		return err
	})
	if errors.Is(err, fs.ErrExist) {
		fmt.Fprintf(stderr, "mirror config init: %s exists. Choose another path; the command never overwrites a "+
			"file.\n", *output)
		return exitFail
	}
	if err != nil {
		fmt.Fprintf(stderr, "mirror config init: cannot write %s: %v\n", *output, err)
		return exitFail
	}
	fmt.Fprintln(stdout, *output)
	return exitOK
}

// writeNew creates path and writes it with write: with mode 0600, and on Windows with an access list for the user,
// SYSTEM, and Administrators only. It never overwrites a file, also not one that appears between a check and the
// write. When the write or the close fails, it removes the file, so no half written config file is left behind.
func writeNew(path string, write func(io.Writer) error) error {
	f, err := fileperm.Create(path)
	if err != nil {
		return err
	}
	err = errors.Join(write(f), f.Close())
	if err != nil {
		err = errors.Join(err, os.Remove(path))
	}
	return err
}

// configPath returns the path from --config or MIRROR_CONFIG, or "" for neither.
func configPath(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	return os.Getenv(configEnv)
}

// loadFile reads and checks a config file. It prints every finding to stderr and returns nil on failure.
func loadFile(path string, stderr io.Writer) *config.Settings {
	data, err := readFile(path)
	if err != nil {
		fmt.Fprintf(stderr, "%s: cannot read the config file: %v\n", path, err)
		return nil
	}
	s, err := config.Load(path, data)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return nil
	}
	return s
}

// readFile reads at most config.MaxFileSize+1 bytes, so Load can refuse a file that is too large without the
// command reading all of it.
func readFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			return nil, pe.Err
		}
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, config.MaxFileSize+1))
}

func configCheck(args []string, stdout, stderr io.Writer) int {
	flags := newFlags("check", stderr)
	file := flags.String("config", "", "the config file `path`; default: $"+configEnv)
	skipSecrets := flags.Bool("skip-secrets", false, "check only the form of the secret references, not their values")
	if code := parseFlags(flags, args, stderr); code >= 0 {
		return code
	}
	path := configPath(*file)
	if path == "" {
		fmt.Fprintf(stderr, "mirror config check: no config file. Name it with --config or %s.\n", configEnv)
		return exitUsage
	}
	s := loadFile(path, stderr)
	if s == nil {
		return exitFail
	}
	// The checks of the files and of the policies read different settings, so both run and the command reports the
	// findings of both at once, in the order of the lines.
	var findings config.ErrorList
	if err := s.CheckFiles(!*skipSecrets); err != nil {
		var list config.ErrorList
		if !errors.As(err, &list) {
			fmt.Fprintln(stderr, err)
			return exitFail
		}
		findings = append(findings, list...)
	}
	findings = append(findings, policyFindings(s)...)
	if len(findings) > 0 {
		findings.Sort()
		fmt.Fprintln(stderr, findings)
		return exitFail
	}
	for _, w := range s.Warnings(time.Now()) {
		fmt.Fprintln(stderr, w)
	}
	fmt.Fprintf(stdout, "ok: %s, version %d, %d mirrors\n", path, s.Version, len(s.Mirrors))
	return exitOK
}

// policyFindings merges the policy of each mirror as the start does, so a name that the rules of its package type
// refuse is a finding here too. Each mirror is checked on its own, so that every finding names its mirror and points
// to the entry with the name, or to the line of the mirror. The entries of the database are checked at the start and
// at a reload: check opens no database.
func policyFindings(s *config.Settings) config.ErrorList {
	var out config.ErrorList
	for _, name := range slices.Sorted(maps.Keys(s.Mirrors)) {
		one := *s
		one.Mirrors = map[string]*config.Mirror{name: s.Mirrors[name]}
		err := service.CheckPolicies(&one)
		if err == nil {
			continue
		}
		prefix := "mirror " + name + ": "
		for _, line := range strings.Split(err.Error(), "\n") {
			if !strings.HasPrefix(line, prefix) {
				line = prefix + line
			}
			value, version := quotedValue(line)
			out = append(out, s.EntryFinding(name, value, version, line))
		}
	}
	return out
}

// quotedValue returns the first package name or version that a policy finding quotes, as `name "x"` or
// `version "1.0"`, and whether it is a version. It returns "" when the line quotes neither.
func quotedValue(line string) (string, bool) {
	best, version := -1, false
	for _, label := range []string{`name "`, `version "`} {
		if i := strings.Index(line, label); i >= 0 && (best < 0 || i < best) {
			best, version = i+len(label)-1, label == `version "`
		}
	}
	if best < 0 {
		return "", false
	}
	q, err := strconv.QuotedPrefix(line[best:])
	if err != nil {
		return "", false
	}
	v, _ := strconv.Unquote(q)
	return v, version
}

func configShow(args []string, stdout, stderr io.Writer) int {
	flags := newFlags("show", stderr)
	file := flags.String("config", "", "the config file `path`; default: $"+configEnv)
	if code := parseFlags(flags, args, stderr); code >= 0 {
		return code
	}
	s := config.Defaults()
	if path := configPath(*file); path != "" {
		if s = loadFile(path, stderr); s == nil {
			return exitFail
		}
	} else {
		fmt.Fprintln(stderr, "no config file, using the built-in defaults")
	}
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	for _, l := range s.Lines() {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", l.Key, l.Value, l.Source)
	}
	if err := tw.Flush(); err != nil {
		return exitFail
	}
	return exitOK
}
