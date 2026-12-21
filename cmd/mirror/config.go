// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/tobias-nawa/mirror/internal/certs"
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
	for _, w := range s.FileWarnings(time.Now()) {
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

// certsNewCA runs `mirror certs new-ca`: a new CA for the tls.names of the config file, with every mirror on the CA
// folder stopped. The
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
	// A running mirror holds the lock on its CA folder and signs with the CA it loaded, whatever config file or
	// socket it uses. The check before the question saves a question that cannot lead anywhere; Replace checks
	// again, because a mirror may start while the question waits.
	if err := certs.CheckFree(caDir); err != nil {
		return newCAFailed(stderr, caDir, err)
	}
	names := strings.Join(s.TLS.Names, ", ")
	fmt.Fprintf(stderr, "The new CA may sign for %s and the names below them. Every client must trust the new "+
		"ca.crt; the old key is deleted, and the old certificates move to a folder old-<time> in %s.\n",
		printable(names), printable(caDir))
	if !*yes && !confirmNewCA(stderr) {
		return exitFail
	}
	ca, kept, err := certs.Replace(caDir, s.TLS.Names, certs.Options{})
	if err != nil {
		return newCAFailed(stderr, caDir, err)
	}
	fmt.Fprintf(stdout, "created a new CA for %s\n", printable(names))
	fmt.Fprintf(stdout, "CA certificate: %s\n", printable(ca.CertPath()))
	fmt.Fprintf(stdout, "SHA-256 fingerprint: %s\n", ca.Fingerprint())
	if kept != "" {
		fmt.Fprintf(stdout, "old CA certificates: %s\n", printable(filepath.Join(caDir, kept)))
		fmt.Fprintln(stdout, "Give every client the new ca.crt. Once a client trusts it, remove the old ca.crt "+
			"from that client.")
	}
	return exitOK
}

// newCAFailed prints why new-ca stopped and returns exitFail.
func newCAFailed(stderr io.Writer, caDir string, err error) int {
	if errors.Is(err, certs.ErrInUse) {
		fmt.Fprintf(stderr, "mirror certs new-ca: a mirror runs or starts with the CA folder %s; stop it, then run "+
			"the command again. Nothing changed.\n", printable(caDir))
		return exitFail
	}
	fmt.Fprintln(stderr, "mirror certs new-ca:", err)
	return exitFail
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
