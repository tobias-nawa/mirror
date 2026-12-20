// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package hostcall

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// folderFixture returns a socket folder that passes the checks, its parent, and the user id of this process.
func folderFixture(t *testing.T) (dir, base string, uid uint32) {
	t.Helper()
	dir = safeDir(t, serverCheck)
	uid, err := euid()
	if err != nil {
		t.Fatal(err)
	}
	return dir, filepath.Dir(dir), uid
}

// mk creates a folder with exactly mode, whatever the umask.
func mk(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Mkdir(path, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestCheckServerFolderLink(t *testing.T) {
	_, base, _ := folderFixture(t)
	target := filepath.Join(base, "target")
	mk(t, target, 0o700)
	mk(t, filepath.Join(target, "run"), 0o700)
	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	err := serverCheck(filepath.Join(link, "run"))
	var fe *FolderError
	if !errors.As(err, &fe) || !strings.Contains(fe.Reason, link+" is a symbolic link to "+target) ||
		!strings.Contains(fe.Fix, filepath.Join(target, "run")) {
		t.Errorf("link in the path: %v", err)
	}
	if err := serverCheck(link); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("link as the folder: %v", err)
	}
}

func TestCheckServerFolderParentWritableByOthers(t *testing.T) {
	_, base, _ := folderFixture(t)
	open := filepath.Join(base, "open")
	mk(t, open, 0o777)
	mk(t, filepath.Join(open, "run"), 0o700)
	if err := serverCheck(filepath.Join(open, "run")); err == nil ||
		!strings.Contains(err.Error(), open+" can be written by other accounts") {
		t.Errorf("open parent: %v", err)
	}
}

func TestCheckServerFolderParentWritableByTheGroup(t *testing.T) {
	_, base, _ := folderFixture(t)
	grp := filepath.Join(base, "grp")
	mk(t, grp, 0o770)
	mk(t, filepath.Join(grp, "run"), 0o700)
	if err := serverCheck(filepath.Join(grp, "run")); err == nil {
		t.Errorf("a parent with group write passed")
	}
}

func TestCheckServerFolderFile(t *testing.T) {
	_, base, _ := folderFixture(t)
	f := filepath.Join(base, "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := serverCheck(f); err == nil || !strings.Contains(err.Error(), "is not a folder") {
		t.Errorf("file: %v", err)
	}
}

func TestCheckServerFolderMissing(t *testing.T) {
	_, base, _ := folderFixture(t)
	if err := serverCheck(filepath.Join(base, "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing folder: %v", err)
	}
}

func TestCheckServerFolderOtherOwner(t *testing.T) {
	dir, _, uid := folderFixture(t)
	_, err := checkTree(dir, unixRule{owners: []uint32{uid + 1}, gid: -1})
	if err == nil || !strings.Contains(err.Error(), "belongs to") {
		t.Errorf("owner: %v", err)
	}
}

func TestCheckServerFolderParentOfAnotherOwner(t *testing.T) {
	dir, base, uid := folderFixture(t)
	if err := checkParent(dir, base, []uint32{uid + 1}); err == nil || !strings.Contains(err.Error(), "belongs to") {
		t.Errorf("parent owner: %v", err)
	}
}

func TestCheckFolderMode(t *testing.T) {
	dir := safeDir(t, serverCheck)
	uid, _ := euid()
	gid := int64(os.Getgid())
	for _, c := range []struct {
		name string
		mode os.FileMode
		gid  int64
		ok   bool
	}{
		{"private", 0o700, -1, true},
		{"group without host.group", 0o750, -1, false},
		{"group", 0o750, gid, true},
		{"group write", 0o770, gid, false},
		{"others", 0o701, -1, false},
		{"other group", 0o750, gid + 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := os.Chmod(dir, c.mode); err != nil {
				t.Fatal(err)
			}
			_, err := checkTree(dir, unixRule{owners: []uint32{uid}, mode: true, gid: c.gid})
			if (err == nil) != c.ok {
				t.Errorf("mode %04o, gid %d: %v", c.mode, c.gid, err)
			}
		})
	}
}

func TestLookupGroup(t *testing.T) {
	for _, c := range []struct {
		in   string
		want int64
		ok   bool
	}{
		{"", -1, true}, {"1234", 1234, true}, {"no-such-group-of-mirror", -1, false},
	} {
		got, err := lookupGroup(c.in)
		if got != c.want || (err == nil) != c.ok {
			t.Errorf("lookupGroup(%q) = %d, %v", c.in, got, err)
		}
	}
}

func TestQuoteList(t *testing.T) {
	for _, c := range []struct {
		in   []string
		want string
	}{
		{nil, "nobody"}, {[]string{"a"}, "a"}, {[]string{"a", "b"}, "a or b"}, {[]string{"a", "b", "c"}, "a, b, or c"},
	} {
		if got := quoteList(c.in); got != c.want {
			t.Errorf("quoteList(%v) = %q", c.in, got)
		}
	}
}
