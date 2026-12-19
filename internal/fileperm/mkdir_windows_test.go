// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build windows

package fileperm

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// sharedDir returns a folder whose access list lets the group Users read everything below it, as the root of a
// drive does.
func sharedDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	setDACL(t, dir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+userSID(t)+")(A;OICI;0x1200a9;;;BU)")
	return dir
}

// wantPrivate fails the test when an allow entry of the access list of path names an account other than the user,
// SYSTEM, and Administrators, or when Check refuses path.
func wantPrivate(t *testing.T, path string) {
	t.Helper()
	text := sddlOf(t, path)
	t.Logf("SDDL of %s: %s", filepath.Base(path), text)
	entries, err := parseDACL(text)
	if err != nil {
		t.Fatalf("parseDACL: %v", err)
	}
	if len(entries) == 0 {
		t.Errorf("%s has an empty access list", filepath.Base(path))
	}
	user := userSID(t)
	for _, e := range entries {
		sid, err := windows.StringToSid(e.sid)
		if err != nil {
			t.Fatalf("StringToSid(%q): %v", e.sid, err)
		}
		if e.typ != "D" && e.sid != "SY" && e.sid != "BA" && sid.String() != user {
			t.Errorf("%s gives %s (%s) an entry of type %s", filepath.Base(path), e.sid, sid, e.typ)
		}
	}
	if err := checkPath(t, path); err != nil {
		t.Errorf("Check of %s: %v", filepath.Base(path), err)
	}
}

// TestMkdirAllInherits creates folders in a folder that Users may read. The new folders, and a file and a folder
// that another call creates in them without a security descriptor, as SQLite does for its journal file, must give
// rights to the user, SYSTEM, and Administrators only.
func TestMkdirAllInherits(t *testing.T) {
	shared := sharedDir(t)
	data := filepath.Join(shared, "data", "db")
	if err := MkdirAll(data); err != nil {
		t.Fatal(err)
	}
	wantPrivate(t, filepath.Join(shared, "data"))
	wantPrivate(t, data)
	journal := filepath.Join(data, "mirror.db-journal")
	writeFile(t, journal)
	wantPrivate(t, journal)
	if got := sddlOf(t, journal); !strings.Contains(got, ";ID;") {
		t.Errorf("the journal file inherits nothing from its folder: %s", got)
	}
	sub := filepath.Join(data, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	wantPrivate(t, sub)
	inner := filepath.Join(sub, "file")
	writeFile(t, inner)
	wantPrivate(t, inner)
}

// TestMkdirAllKeepsExisting leaves an existing folder as it is: it is the caller that checks it.
func TestMkdirAllKeepsExisting(t *testing.T) {
	shared := sharedDir(t)
	before := sddlOf(t, shared)
	if err := MkdirAll(shared); err != nil {
		t.Fatal(err)
	}
	if after := sddlOf(t, shared); after != before {
		t.Errorf("MkdirAll changed an existing folder: %s, was %s", after, before)
	}
	file := filepath.Join(t.TempDir(), "file")
	writeFile(t, file)
	if err := MkdirAll(file); err == nil {
		t.Error("MkdirAll of a file succeeded")
	}
	if err := MkdirAll(filepath.Join(file, "sub")); err == nil {
		t.Error("MkdirAll below a file succeeded")
	}
}

func TestMkdirErrors(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "data")
	if err := Mkdir(dir); err != nil {
		t.Fatal(err)
	}
	if err := Mkdir(dir); !errors.Is(err, fs.ErrExist) {
		t.Errorf("Mkdir of an existing folder: %v, want fs.ErrExist", err)
	}
	if err := Mkdir(filepath.Join(base, "missing", "data")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Mkdir in a missing folder: %v, want fs.ErrNotExist", err)
	}
	if err := Mkdir("a\x00b"); err == nil {
		t.Error("Mkdir of a name with a NUL byte succeeded")
	}
}

// TestMkdirDanglingLink puts a link to a missing folder at the path. Mkdir must refuse it and must not create the
// target.
func TestMkdirDanglingLink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skip("cannot create a symbolic link:", err)
	}
	if err := Mkdir(link); err == nil {
		t.Fatal("Mkdir at a dangling link succeeded")
	}
	if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Mkdir made the target of the link: %v", err)
	}
}

// TestCheckDirInheritance refuses a folder whose entries new files do not inherit: such a file would get the default
// access list of the process token, which no check reads.
func TestCheckDirInheritance(t *testing.T) {
	user := userSID(t)
	cases := []struct {
		name, flags string
		ok          bool
	}{
		{"files and folders inherit", "OICI", true},
		{"no inheritance", "", false},
		{"files only", "OI", false},
		{"folders only", "CI", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "data")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			f := c.flags
			setDACL(t, dir, "D:P(A;"+f+";FA;;;SY)(A;"+f+";FA;;;BA)(A;"+f+";FA;;;"+user+")")
			d, err := os.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			if err := Check(d); err != nil {
				t.Errorf("Check: %v", err)
			}
			err = CheckDir(d)
			switch {
			case c.ok && err != nil:
				t.Errorf("CheckDir: %v", err)
			case !c.ok && (!errors.Is(err, ErrNotPrivate) || !strings.Contains(err.Error(), "do not inherit")):
				t.Errorf("CheckDir: %v, want a refusal of the inheritance", err)
			}
		})
	}
}

func TestLongPath(t *testing.T) {
	long := `C:\` + strings.Repeat(`a\`, 130) + "b"
	share := `\\server\share\` + strings.Repeat(`a\`, 130) + "b"
	cases := []struct{ in, want string }{
		{`C:\data`, `C:\data`},
		{long, `\\?\` + long},
		{share, `\\?\UNC\server\share\` + strings.Repeat(`a\`, 130) + "b"},
		{`\\?\` + long, `\\?\` + long},
		{`\\.\pipe\mirror`, `\\.\pipe\mirror`},
	}
	for _, c := range cases {
		if got := longPath(c.in); got != c.want {
			t.Errorf("longPath(%.40q...) = %.60q..., want %.60q...", c.in, got, c.want)
		}
	}
}

// TestLongPaths creates a folder tree, a folder, and a file whose paths are longer than MAX_PATH (260).
func TestLongPaths(t *testing.T) {
	base := t.TempDir()
	deep := base
	for len(deep) < 300 {
		deep = filepath.Join(deep, strings.Repeat("d", 40))
	}
	if err := MkdirAll(deep); err != nil {
		t.Fatalf("MkdirAll of a path of %d characters: %v", len(deep), err)
	}
	// GetNamedSecurityInfo in wantPrivate takes the path as it is, so it gets the prefix too.
	wantPrivate(t, longPath(deep))
	one := filepath.Join(deep, "one")
	if err := Mkdir(one); err != nil {
		t.Fatalf("Mkdir of a path of %d characters: %v", len(one), err)
	}
	wantPrivate(t, longPath(one))
	mustCreate(t, filepath.Join(one, "key"))
	wantPrivate(t, longPath(filepath.Join(one, "key")))
}
