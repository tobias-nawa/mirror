// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"fmt"
	"io/fs"
	"slices"
	"strings"
)

// keySize is the size of the database key and of the key of encrypted blobs: 32 bytes (xts.KeySize of
// modernc.org/sqlite/vfs/xts, blob.KeySize).
const keySize = 32

// checkKeyFile refuses a key in place that is not a regular file of keySize bytes. A shorter file is the rest of a
// write that stopped, and a new key could not read the database of the old one, so the installer stops and names it.
func checkKeyFile(mode fs.FileMode, size int64) error {
	if !mode.IsRegular() {
		return fmt.Errorf("it is not a regular file (%s)", mode.Type())
	}
	if size != keySize {
		return fmt.Errorf("it has %d bytes; a key has %d", size, keySize)
	}
	return nil
}

// fileAttributeReparsePoint is FILE_ATTRIBUTE_REPARSE_POINT: a symbolic link, a junction, or another reparse point
// (https://learn.microsoft.com/en-us/windows/win32/fileio/file-attribute-constants).
const fileAttributeReparsePoint = 0x400

// checkNoReparse refuses a Windows path when it or a parent below the drive is a reparse point. Any account may
// create a folder in ProgramData, also a junction to a folder of Administrators: the checks of the owner and the
// list would read the target, and the account could point the junction elsewhere later. attrs returns the file
// attributes of a path without following a reparse point.
func checkNoReparse(path string, attrs func(string) (uint32, error)) error {
	for p := path; len(p) > len(`C:\`); {
		a, err := attrs(p)
		if err != nil {
			return err
		}
		if a&fileAttributeReparsePoint != 0 {
			return fmt.Errorf("%s is a junction or a link; remove it", p)
		}
		i := strings.LastIndexByte(p, '\\')
		if i < 0 {
			break
		}
		p = p[:i]
	}
	return nil
}

// windowsCommandLine joins a program and its arguments as mgr.CreateService does with syscall.EscapeArg, so the
// result equals the command line that the service manager stores (src/syscall/exec_windows.go in Go 1.27).
func windowsCommandLine(argv []string) string {
	parts := make([]string, len(argv))
	for i, a := range argv {
		parts[i] = escapeArg(a)
	}
	return strings.Join(parts, " ")
}

// escapeArg quotes one argument by the rules of CommandLineToArgvW: a quote gets a backslash, and so does every
// backslash before a quote, also before the closing quote of an argument with a space.
func escapeArg(s string) string {
	if s == "" {
		return `""`
	}
	space := strings.ContainsAny(s, " \t")
	if !space && !strings.ContainsAny(s, `"\`) {
		return s
	}
	var b strings.Builder
	if space {
		b.WriteByte('"')
	}
	slashes := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			slashes++
		case '"':
			b.WriteString(strings.Repeat(`\`, slashes+1))
			slashes = 0
		default:
			slashes = 0
		}
		b.WriteByte(s[i])
	}
	if space {
		b.WriteString(strings.Repeat(`\`, slashes) + `"`)
	}
	return b.String()
}

// serviceMayWrite reports whether the service account may hold a right to change the object of a step that is in
// place: only where the step gives it full control, such as the data folder and the keys. A folder of the config file
// that the service could change would let it replace that file.
func serviceMayWrite(s Step) bool {
	return s.ACL != nil && slices.Contains(s.ACL.Full, windowsUser)
}
