// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

// fakeAccounts answers the lookups of OSHost from fixed maps, so the tests need no account of the machine.
func fakeAccounts(h *OSHost, users map[string]*user.User, groups map[string]*user.Group) {
	h.lookupUser = func(n string) (*user.User, error) {
		if u, ok := users[n]; ok {
			return u, nil
		}
		return nil, user.UnknownUserError(n)
	}
	h.lookupGroup = func(n string) (*user.Group, error) {
		if g, ok := groups[n]; ok {
			return g, nil
		}
		return nil, user.UnknownGroupError(n)
	}
	h.lookupUID = func(id string) (*user.User, error) {
		for _, u := range users {
			if u.Uid == id {
				return u, nil
			}
		}
		return nil, user.UnknownUserIdError(0)
	}
	h.lookupGID = func(id string) (*user.Group, error) {
		for _, g := range groups {
			if g.Gid == id {
				return g, nil
			}
		}
		return nil, user.UnknownGroupIdError(id)
	}
}

func writeTemp(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestOSHostFiles(t *testing.T) {
	root := t.TempDir()
	h := &OSHost{Root: root}
	writeTemp(t, root, "a", "one")
	src := writeTemp(t, t.TempDir(), "b", "one")
	other := writeTemp(t, t.TempDir(), "c", "two")
	if ok, err := h.Exists("/a"); !ok || err != nil {
		t.Errorf("Exists /a: %v %v", ok, err)
	}
	if ok, err := h.Exists("/missing"); ok || err != nil {
		t.Errorf("Exists /missing: %v %v", ok, err)
	}
	if data, err := h.ReadFile("/a", 3); string(data) != "one" || err != nil {
		t.Errorf("ReadFile: %q %v", data, err)
	}
	if _, err := h.ReadFile("/a", 2); err == nil {
		t.Error("ReadFile read past its limit")
	}
	if _, err := h.ReadFile("/missing", 2); err == nil {
		t.Error("ReadFile of a missing file")
	}
	if same, err := h.SameFile(src, "/a"); !same || err != nil {
		t.Errorf("SameFile: %v %v", same, err)
	}
	if same, err := h.SameFile(other, "/a"); same || err != nil {
		t.Errorf("SameFile of two programs: %v %v", same, err)
	}
	if _, err := h.SameFile(filepath.Join(root, "missing"), "/a"); err == nil {
		t.Error("SameFile of a missing program")
	}
}

func TestOSHostRemove(t *testing.T) {
	root := t.TempDir()
	h := &OSHost{Root: root}
	writeTemp(t, root, "a", "one")
	if err := h.Remove("/a"); err != nil {
		t.Error(err)
	}
	if err := h.Remove("/a"); err != nil {
		t.Errorf("Remove of a missing file: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(root, "x", "y", "z"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := h.Remove("/x"); err == nil {
		t.Error("Remove of a folder with content")
	}
	for _, bad := range []string{"/", "/x", "x/y", ""} {
		if err := h.RemoveAll(bad); err == nil {
			t.Errorf("RemoveAll %q", bad)
		}
	}
	if err := h.RemoveAll("/x/y"); err != nil {
		t.Error(err)
	}
	if ok, _ := h.Exists("/x/y"); ok {
		t.Error("RemoveAll left the folder")
	}
	if (&OSHost{}).real("/etc") != "/etc" {
		t.Error("real without a root")
	}
}

func TestOSHostAccounts(t *testing.T) {
	h := &OSHost{}
	fakeAccounts(h, map[string]*user.User{"mirror": {Uid: "400", Gid: "400", Username: "mirror"}},
		map[string]*user.Group{"mirror": {Gid: "400", Name: "mirror"}, "ops": {Gid: "399", Name: "ops"}})
	for _, tc := range []struct {
		got  func() (bool, error)
		want bool
	}{
		{func() (bool, error) { return h.UserExists("mirror") }, true},
		{func() (bool, error) { return h.UserExists("nobody2") }, false},
		{func() (bool, error) { return h.GroupExists("ops") }, true},
		{func() (bool, error) { return h.GroupExists("nogroup2") }, false},
	} {
		if got, err := tc.got(); got != tc.want || err != nil {
			t.Errorf("got %v %v, want %v", got, err, tc.want)
		}
	}
	if _, err := h.InGroup("nobody2", "ops"); err == nil {
		t.Error("InGroup of an unknown user")
	}
	if _, err := h.InGroup("mirror", "nogroup2"); err == nil {
		t.Error("InGroup of an unknown group")
	}
	if id, err := h.FreeID(398, 400); id != 398 || err != nil {
		t.Errorf("FreeID: %d %v", id, err)
	}
	if _, err := h.FreeID(399, 400); err == nil {
		t.Error("FreeID of a full range")
	}
}

func TestOSHostRunRefusesRelative(t *testing.T) {
	h := &OSHost{}
	for _, argv := range [][]string{nil, {"useradd", "mirror"}} {
		if err := h.Run(argv); err == nil || !strings.Contains(err.Error(), "absolute path") {
			t.Errorf("%q: %v", argv, err)
		}
	}
}

func TestTailBuffer(t *testing.T) {
	var b tailBuffer
	_, _ = b.Write([]byte("start\n" + strings.Repeat("x", maxOutput)))
	_, _ = b.Write([]byte("\x1b[2Jend\t\xff\n"))
	got := b.String()
	if strings.Contains(got, "start") || !strings.HasSuffix(got, "?[2Jend ?") || len(got) > maxOutput {
		t.Errorf("%q", got[len(got)-20:])
	}
}
