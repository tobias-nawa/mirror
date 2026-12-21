// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// runTimeout bounds one program the installer runs. useradd, systemctl, and dscl finish in seconds; a program that
// waits for input it never gets must not hold the installer.
const runTimeout = 2 * time.Minute

// maxOutput is the part of the output of a failed program that its error shows.
const maxOutput = 2 << 10

// OSHost is the machine the installer runs on. With Root set, every path of a step is taken below Root, so a test
// runs the steps in a temporary folder.
type OSHost struct {
	// Root is "" on a real installation.
	Root string
	// NewKey writes a new database key file at a path: store.CreateKey, so the key has the form the database
	// reads.
	NewKey func(path string) error
	// NewBlobKey writes a new key file of encrypted blobs: blob.CreateKey.
	NewBlobKey func(path string) error
	// RootUID is the owner a program must have for FindTool, and the owner CheckExisting trusts besides the
	// service account: 0. A test sets its own id.
	RootUID int

	lookupUser  func(string) (*user.User, error)
	lookupGroup func(string) (*user.Group, error)
	lookupUID   func(string) (*user.User, error)
	lookupGID   func(string) (*user.Group, error)
	env         []string
}

// newKey returns the function that writes the key of the step.
func (h *OSHost) newKey(s Step) func(string) error {
	f := h.NewKey
	if s.Blob {
		f = h.NewBlobKey
	}
	if f == nil {
		return func(string) error { return errors.New("the installer has no code to write this key") }
	}
	return f
}

// NewOSHost returns the host of the running system. env names the variables that the programs it runs may see;
// the rest of the environment of the installer stays out of them.
func NewOSHost(newKey func(string) error, env []string) *OSHost {
	return &OSHost{NewKey: newKey, lookupUser: user.Lookup, lookupGroup: user.LookupGroup, lookupUID: user.LookupId,
		lookupGID: user.LookupGroupId, env: env}
}

// real maps a path of a step below Root.
func (h *OSHost) real(p string) string {
	if h.Root == "" {
		return p
	}
	return filepath.Join(h.Root, filepath.FromSlash(p))
}

// Exists implements Host.
func (h *OSHost) Exists(p string) (bool, error) {
	_, err := os.Lstat(h.real(p))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// ReadFile implements Host.
func (h *OSHost) ReadFile(p string, limit int64) ([]byte, error) {
	f, err := os.Open(h.real(p))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = fmt.Errorf("the file is larger than %d bytes", limit)
	}
	return data, err
}

// SameFile implements Host by the sha256 of both files.
func (h *OSHost) SameFile(src, dst string) (bool, error) {
	a, err := fileHash(src)
	if err != nil {
		return false, err
	}
	b, err := fileHash(h.real(dst))
	return err == nil && bytes.Equal(a, b), err
}

func fileHash(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return nil, err
	}
	return sum.Sum(nil), nil
}

// UserExists implements Host.
func (h *OSHost) UserExists(name string) (bool, error) {
	_, err := h.lookupUser(name)
	var unknown user.UnknownUserError
	if errors.As(err, &unknown) {
		return false, nil
	}
	return err == nil, err
}

// GroupExists implements Host.
func (h *OSHost) GroupExists(name string) (bool, error) {
	_, err := h.lookupGroup(name)
	var unknown user.UnknownGroupError
	if errors.As(err, &unknown) {
		return false, nil
	}
	return err == nil, err
}

// InGroup implements Host.
func (h *OSHost) InGroup(name, group string) (bool, error) {
	u, err := h.lookupUser(name)
	if err != nil {
		return false, err
	}
	g, err := h.lookupGroup(group)
	if err != nil {
		return false, err
	}
	ids, err := u.GroupIds()
	if err != nil {
		return false, err
	}
	for _, id := range ids {
		if id == g.Gid {
			return true, nil
		}
	}
	return false, nil
}

// FreeID implements Host.
func (h *OSHost) FreeID(lo, hi int) (int, error) {
	for id := hi; id >= lo; id-- {
		s := strconv.Itoa(id)
		_, uerr := h.lookupUID(s)
		_, gerr := h.lookupGID(s)
		var nu user.UnknownUserIdError
		var ng user.UnknownGroupIdError
		if errors.As(uerr, &nu) && errors.As(gerr, &ng) {
			return id, nil
		}
	}
	return 0, fmt.Errorf("every id from %d to %d is in use", lo, hi)
}

// Remove implements Host.
func (h *OSHost) Remove(p string) error {
	err := os.Remove(h.real(p))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// RemoveAll implements Host. It refuses a path with fewer than two parts, so a broken layout cannot remove a
// whole volume.
func (h *OSHost) RemoveAll(p string) error {
	parts := strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' })
	if !isAbs(p) || len(parts) < 2 {
		return fmt.Errorf("refusing to remove %q: not a folder of mirror", p)
	}
	return os.RemoveAll(h.real(p))
}

// isAbs reports an absolute path of Linux, macOS, or Windows, whatever the system the installer runs on.
func isAbs(p string) bool {
	return strings.HasPrefix(p, "/") || (len(p) > 2 && isLetter(p[0]) && p[1] == ':' && p[2] == '\\')
}

// Run implements Host. The program is an absolute path, the arguments go to it as a list, and no shell reads them
// (https://pkg.go.dev/os/exec). Its environment holds only the variables of NewOSHost.
func (h *OSHost) Run(argv []string) error {
	if len(argv) == 0 || !filepath.IsAbs(argv[0]) {
		return fmt.Errorf("refusing to run %q: the program must be an absolute path", strings.Join(argv, " "))
	}
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = h.env
	out := &tailBuffer{}
	cmd.Stdout, cmd.Stderr = out, out
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return &ExitError{Program: filepath.Base(argv[0]), Code: exit.ExitCode(), Output: out.String()}
	}
	return err
}

// tailBuffer keeps the last maxOutput bytes written to it.
type tailBuffer struct{ b []byte }

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > maxOutput {
		t.b = t.b[len(t.b)-maxOutput:]
	}
	return len(p), nil
}

// String returns the output on one line, with control characters replaced, so a program cannot write to the
// terminal of the operator through an error message.
func (t *tailBuffer) String() string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return '?'
		}
		return r
	}, string(t.b)))
}

// copyFile copies src to a new file next to dst, fixes its rights with secure, and renames it to dst, so dst is
// either missing or whole. The new file has a random name, so a file that a stopped run left does not block the
// next one, and O_EXCL refuses a name that exists, also as a link.
func (h *OSHost) copyFile(src, dst string, secure func(*os.File) error) (err error) {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	var suffix [8]byte
	// crypto/rand.Read never returns an error (https://pkg.go.dev/crypto/rand#Read).
	_, _ = rand.Read(suffix[:])
	tmp := h.real(dst) + "." + hex.EncodeToString(suffix[:]) + ".new"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(tmp))
		}
	}()
	_, err = io.Copy(out, in)
	if err == nil {
		err = secure(out)
	}
	if err = errors.Join(err, out.Sync(), out.Close()); err != nil {
		return err
	}
	return os.Rename(tmp, h.real(dst))
}
