// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/tobias-nawa/mirror/internal/safetext"
)

// secretRun is the length of a run of hex digits that a message never repeats: the secret of a token is 64 hex
// digits, a token id 16 (docs/concepts/05-roles-and-auth.md, Tokens).
const secretRun = 32

// secretLike reports whether arg may be a token or the secret part of one. The shell history has it already, but a
// message must not put it on the terminal, in a pasted error, or in the log of a CI job again.
func secretLike(arg string) bool {
	err := safetext.Check(strings.ToValidUTF8(arg, ""), len(arg))
	if errors.Is(err, safetext.ErrToken) {
		return true
	}
	run := 0
	for i := range len(arg) {
		if c := arg[i]; (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			if run++; run >= secretRun {
				return true
			}
		} else {
			run = 0
		}
	}
	return false
}

// echoArg is arg for a message, or a note in its place when it may be a token.
func echoArg(arg string) string {
	if secretLike(arg) {
		return "(not repeated: it may be a token)"
	}
	return printable(arg)
}

// checkFlagArgs refuses, before the flag package repeats them, an argument that may be a token (exit code 1, as
// other input that breaks a rule) and a value of a switch such as --yes that is not true or false (exit code 2). It
// prints a message without the argument and returns the exit code, or -1.
func checkFlagArgs(set *flag.FlagSet, args []string) int {
	flags := true
	for _, a := range args {
		if secretLike(a) {
			fmt.Fprintf(set.Output(), "%s: an argument may be a token and is not repeated. A token never goes on "+
				"the command line; name a token by its id\n", set.Name())
			return exitFail
		}
		if a == "--" {
			flags = false
		}
		if name, ok := badSwitch(set, a); flags && ok {
			fmt.Fprintf(set.Output(), "%s: -%s takes no value, or true or false\n", set.Name(), name)
			return exitUsage
		}
	}
	return -1
}

// badSwitch returns the name of the switch that a is, with a value that is not true or false.
func badSwitch(set *flag.FlagSet, a string) (string, bool) {
	name, value, ok := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(a, "-"), "-"), "=")
	if !ok || !strings.HasPrefix(a, "-") {
		return "", false
	}
	f := set.Lookup(name)
	if f == nil {
		return "", false
	}
	if b, isBool := f.Value.(interface{ IsBoolFlag() bool }); !isBool || !b.IsBoolFlag() {
		return "", false
	}
	_, err := strconv.ParseBool(value)
	return name, err != nil
}

// newFlagSet returns the flag set of a command, named name, such as "mirror token create": every command makes its
// flags here and parses them with parseQuiet, so that no error of the flag package reaches stderr.
func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	set := flag.NewFlagSet(name, flag.ContinueOnError)
	set.SetOutput(stderr)
	return set
}

// parseQuiet parses args with set. The flag package repeats a wrong argument in its error, such as "flag provided but
// not defined: -<argument>", and a secret that starts with "-" would be printed (issue #271). Its output goes to
// io.Discard while it parses; the help of -h and of a wrong flag still prints, and a wrong flag gets a fixed message
// without the argument.
func parseQuiet(set *flag.FlagSet, args []string) error {
	out, usage := set.Output(), set.Usage
	set.SetOutput(io.Discard)
	set.Usage = func() {
		set.SetOutput(out)
		fmt.Fprintf(out, "Usage of %s:\n", set.Name())
		set.PrintDefaults()
		set.SetOutput(io.Discard)
	}
	err := set.Parse(args)
	set.SetOutput(out)
	set.Usage = usage
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintf(out, "%s: flag provided but not defined, or a flag value that is not valid (the argument is not "+
			"shown); run %s -h for the flags\n", set.Name(), set.Name())
	}
	return err
}
