// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"flag"
	"fmt"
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
