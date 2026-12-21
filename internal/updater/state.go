// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package updater

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/tobias-nawa/mirror/internal/release"
)

// stateName is the file in the config folder that keeps the highest sequence number and the revocations that
// mirror update accepted (docs/concepts/15-updates.md, Which manifest counts). The service may read it and not
// change it: the config folder belongs to root or Administrators.
const stateName = "release-state"

// maxState bounds the file: a header, a sequence number, and two revocations.
const maxState = 1 << 10

const stateHeader = "mirror-release-state 1"

// readState reads the state, or returns the state of the binary when the file does not exist. The sequence number
// is never lower than the one built into the binary.
func readState(path string, builtIn uint64) (release.State, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return release.State{Sequence: builtIn}, nil
	}
	if err != nil {
		return release.State{}, fmt.Errorf("cannot read %s: %w", path, err)
	}
	st, err := parseState(data)
	if err != nil {
		return release.State{}, fmt.Errorf("%s: %w; nothing was changed. Restore the file from a backup, or "+
			"remove it to start again from the number inside this program", path, err)
	}
	st.Sequence = max(st.Sequence, builtIn)
	return st, nil
}

// parseState reads the lines "mirror-release-state 1", "sequence <n>", and any number of "revoke <key id>", each
// ending in LF.
func parseState(data []byte) (release.State, error) {
	if len(data) > maxState || !bytes.HasSuffix(data, []byte("\n")) {
		return release.State{}, errors.New("the file is too large or does not end with a line end")
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) < 2 || lines[0] != stateHeader {
		return release.State{}, errors.New("the file does not start with " + stateHeader)
	}
	num, ok := strings.CutPrefix(lines[1], "sequence ")
	n, err := strconv.ParseUint(num, 10, 63)
	if !ok || err != nil || strconv.FormatUint(n, 10) != num {
		return release.State{}, errors.New("the second line is not a sequence number")
	}
	st := release.State{Sequence: n}
	for _, l := range lines[2:] {
		id, ok := strings.CutPrefix(l, "revoke ")
		if !ok || !strings.HasPrefix(id, "SHA256:") || len(id) != len("SHA256:")+43 {
			return release.State{}, fmt.Errorf("the line %q is not a revocation", printable(l))
		}
		st.Revoked = append(st.Revoked, id)
	}
	return st, nil
}

// formatState is the content of the file for a state.
func formatState(st release.State) []byte {
	var b strings.Builder
	b.WriteString(stateHeader + "\nsequence " + strconv.FormatUint(st.Sequence, 10) + "\n")
	for _, id := range st.Revoked {
		b.WriteString("revoke " + id + "\n")
	}
	return []byte(b.String())
}

// writeState replaces the file through a new file in the same folder and a rename, so a reader sees the old or the
// new state and never a part. The new file inherits the rights of the folder on Windows; elsewhere every account
// may read it, as the config folder lets the operators read the config file.
func writeState(path string, st release.State) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".release-state-*")
	if err != nil {
		return fmt.Errorf("cannot write %s: %w", path, err)
	}
	_, err = tmp.Write(formatState(st))
	if err == nil {
		err = tmp.Chmod(0o644)
	}
	err = errors.Join(err, tmp.Sync(), tmp.Close())
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		return errors.Join(fmt.Errorf("cannot write %s: %w", path, err), removeMissing(tmp.Name()))
	}
	return nil
}

// removeMissing removes a file; a file that is gone already is fine.
func removeMissing(p string) error {
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// printable shows a value from a file in a message: printable ASCII, at most 64 bytes.
func printable(s string) string {
	if len(s) > 64 {
		return "(too long to show)"
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return "(cannot be shown)"
		}
	}
	return s
}
