// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostcall

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// FolderError is a socket folder, or one of its parents, that fails a check of
// docs/concepts/11-host-operation.md (Checks at the start, Which socket the client trusts).
type FolderError struct {
	// Dir is the socket folder.
	Dir string
	// Reason names the folder or the link that failed and what is wrong with it.
	Reason string
	// Fix says what to do.
	Fix string
}

func (e *FolderError) Error() string {
	return fmt.Sprintf("socket folder %s: %s.\n%s", e.Dir, e.Reason, e.Fix)
}

// The advice that ends a refusal.
const (
	fixRights = "Fix the rights of the folder."
	fixLink   = "Set host.socket_dir to a path without links, such as %s."
)

// linkError returns the refusal of a symbolic link (or, on Windows, another reparse point) at link in the path of
// dir. It names the target, and the path of dir with every link resolved, so the operator can write that path.
func linkError(dir, link string) *FolderError {
	target, err := os.Readlink(link)
	reason := link + " is a symbolic link"
	if err == nil {
		reason += " to " + target
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		resolved = "the folder it points to"
	}
	return &FolderError{Dir: dir, Reason: reason, Fix: fmt.Sprintf(fixLink, resolved)}
}

// parents returns the parent folders of dir, nearest first, up to the root of its volume.
func parents(dir string) []string {
	var out []string
	for p := filepath.Dir(dir); ; p = filepath.Dir(p) {
		out = append(out, p)
		if filepath.Dir(p) == p {
			return out
		}
	}
}

// absFolder returns dir as an absolute and clean path. A relative dir is the default folder below the working
// directory.
func absFolder(dir string) (string, error) {
	if dir == "" {
		return "", errors.New("no socket folder")
	}
	return filepath.Abs(dir)
}

// lstat reads the kind of path without following a link at its end. A missing folder and one the caller cannot open
// keep their fs error, so a command can tell "not running" from "no access".
func lstat(path string) (fs.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			return nil, &fs.PathError{Op: "stat", Path: path, Err: pe.Err}
		}
		return nil, err
	}
	return info, nil
}

// quoteList joins names for a message: "a", "a or b", "a, b, or c".
func quoteList(names []string) string {
	switch len(names) {
	case 0:
		return "nobody"
	case 1:
		return names[0]
	case 2:
		return names[0] + " or " + names[1]
	}
	return strings.Join(names[:len(names)-1], ", ") + ", or " + names[len(names)-1]
}
