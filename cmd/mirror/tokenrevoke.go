// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// answerIn returns the input that answers a question, and whether it is a terminal. A variable, so a test can
// stand in for the terminal.
var answerIn = stdinTerminal

// stdinTerminal is stdin and whether it is a terminal. /dev/null is a character device as well; it answers nothing,
// which cancels.
func stdinTerminal() (io.Reader, bool) {
	info, err := os.Stdin.Stat()
	return os.Stdin, err == nil && info.Mode()&os.ModeCharDevice != 0
}

// tokenRevoke revokes a token. A revocation destroys a credential, so it runs only after y to the question on a
// terminal, or with --yes (docs/concepts/11-host-operation.md, Confirmation).
func tokenRevoke(args []string, stdout, stderr io.Writer) int {
	set, path := tokenFlags("revoke", stderr)
	yes := set.Bool("yes", false, "revoke without the question")
	id, file, code := tokenIDCommand("revoke", set, path, args, stderr)
	if code >= 0 {
		return code
	}
	// The question repeats the id, so a token pasted in its place is refused first and never echoed.
	if bad := checkTokenID(id); bad != nil {
		fmt.Fprintln(stderr, "mirror:", printable(bad.Message))
		return exitFail
	}
	if !*yes && !confirmRevoke(id, stderr) {
		return exitFail
	}
	return tokenCall(file, stderr, func(ctx context.Context, c *hostcall.Client) int {
		got, code := callOne[hostcall.TokenRevoked](ctx, c, hostcall.CallTokenRevoke, hostcall.TokenIDArgs{ID: id},
			true, stderr)
		if code != exitOK {
			return code
		}
		if got.Already {
			fmt.Fprintf(stdout, "revoked %s on %s\n", printable(got.ID), got.RevokedAt.UTC().Format(time.RFC3339))
		} else {
			fmt.Fprintf(stdout, "revoked %s\n", printable(got.ID))
		}
		return exitOK
	})
}

// confirmRevoke asks the operator on the terminal and reports whether the answer is y. Without a terminal there is
// nobody to ask: it refuses and names --yes.
func confirmRevoke(id string, stderr io.Writer) bool {
	in, terminal := answerIn()
	if !terminal {
		fmt.Fprintln(stderr, "mirror token revoke: no terminal to ask; pass --yes to revoke without the question")
		return false
	}
	fmt.Fprintf(stderr, "Revoke token %s? Builds that use it stop. [y/N] ", printable(id))
	line, _ := bufio.NewReaderSize(io.LimitReader(in, 64), 64).ReadString('\n')
	if strings.EqualFold(strings.TrimSpace(line), "y") {
		return true
	}
	fmt.Fprintln(stderr, "mirror token revoke: canceled; nothing changed. Pass --yes to revoke without the question.")
	return false
}
