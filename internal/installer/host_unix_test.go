// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package installer

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// tempHost is an OSHost below a temporary root in which every account name is the account of the test, so the
// steps of a system installation run without root.
func tempHost(t *testing.T) *OSHost {
	t.Helper()
	uid, gid := strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid())
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	// The name lets GroupIds read the groups of the account without cgo.
	me := &user.User{Uid: uid, Gid: gid, Username: current.Username}
	group := &user.Group{Gid: gid}
	newKey := func(p string) error { return os.WriteFile(p, bytes.Repeat([]byte{7}, 32), 0o600) }
	h := &OSHost{Root: t.TempDir(), RootUID: os.Getuid(), NewKey: newKey, NewBlobKey: newKey}
	users := map[string]*user.User{}
	groups := map[string]*user.Group{}
	for _, n := range []string{"root", linuxUser, darwinUser} {
		users[n] = me
	}
	for _, n := range []string{"root", "wheel", linuxUser, darwinUser, operators} {
		groups[n] = group
	}
	fakeAccounts(h, users, groups)
	return h
}

func modeOf(t *testing.T, h *OSHost, p string) fs.FileMode {
	t.Helper()
	info, err := os.Lstat(h.real(p))
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func TestOSHostSteps(t *testing.T) {
	h := tempHost(t)
	if err := h.MakeDir(Step{Path: "/etc/mirror", Mode: 0o750, Owner: "root", Group: operators}); err != nil {
		t.Fatal(err)
	}
	if m := modeOf(t, h, "/etc/mirror"); m != 0o750 {
		t.Errorf("folder mode %04o", m)
	}
	s := Step{Path: "/etc/mirror/mirror.toml", Data: []byte("version = 1\n"), Mode: 0o640, Owner: "root",
		Group: linuxUser}
	if err := h.WriteFile(s); err != nil {
		t.Fatal(err)
	}
	if m := modeOf(t, h, s.Path); m != 0o640 {
		t.Errorf("file mode %04o", m)
	}
	if err := h.WriteFile(s); !errors.Is(err, fs.ErrExist) {
		t.Errorf("WriteFile overwrote a file: %v", err)
	}
	if err := h.CreateKey(Step{Path: "/etc/mirror/database.key", Mode: 0o600, Owner: linuxUser}); err != nil {
		t.Fatal(err)
	}
	if m := modeOf(t, h, "/etc/mirror/database.key"); m != 0o600 {
		t.Errorf("key mode %04o", m)
	}
	src := writeTemp(t, t.TempDir(), "mirror", "program")
	if err := h.MakeDir(Step{Path: "/usr/local/bin", Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	if err := h.CopyBinary(Step{Path: "/usr/local/bin/mirror", Src: src, Mode: 0o755, Owner: "root"}); err != nil {
		t.Fatal(err)
	}
	if same, err := h.SameFile(src, "/usr/local/bin/mirror"); !same || err != nil {
		t.Errorf("copy: %v %v", same, err)
	}
	if m := modeOf(t, h, "/usr/local/bin/mirror"); m != 0o755 {
		t.Errorf("program mode %04o", m)
	}
	if ok, _ := h.Exists("/usr/local/bin/mirror.new"); ok {
		t.Error("the temporary copy is left")
	}
}

func TestOSHostStepErrors(t *testing.T) {
	h := tempHost(t)
	bad := []Step{{Path: "/x", Owner: "nobody2"}, {Path: "/x", Group: "nogroup2"}}
	for _, s := range bad {
		if err := h.MakeDir(s); err == nil {
			t.Errorf("MakeDir with %+v", s)
		}
		s.Path = "/f"
		if err := h.WriteFile(s); err == nil {
			t.Errorf("WriteFile with %+v", s)
		}
		if ok, _ := h.Exists("/f"); ok {
			t.Error("a failed write left its file")
		}
	}
}

func TestOSHostBrokenIDs(t *testing.T) {
	h := tempHost(t)
	if err := h.MakeDir(Step{Path: "/x/y", Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	h.lookupUser = func(string) (*user.User, error) { return &user.User{Uid: "x"}, nil }
	h.lookupGroup = func(string) (*user.Group, error) { return &user.Group{Gid: "x"}, nil }
	for _, s := range []Step{{Owner: "a"}, {Group: "a"}} {
		if _, _, err := h.ids(s); err == nil {
			t.Errorf("ids took a broken id: %+v", s)
		}
	}
	if err := h.WriteFile(Step{Path: "/missing/f"}); err == nil {
		t.Error("WriteFile into a missing folder")
	}
	if err := h.CopyBinary(Step{Path: "/x/z", Src: writeTemp(t, t.TempDir(), "m", "p"), Owner: "a"}); err == nil {
		t.Error("CopyBinary with a broken owner")
	}
	if err := h.MakeDir(Step{Path: "/x/y/z", Owner: "a"}); err == nil {
		t.Error("MakeDir with a broken owner")
	}
}

func TestOSHostKeyAndCopyErrors(t *testing.T) {
	h := tempHost(t)
	if err := h.MakeDir(Step{Path: "/x/y", Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	h.NewKey = func(string) error { return errFake }
	if err := h.CreateKey(Step{Path: "/k"}); !errors.Is(err, errFake) {
		t.Errorf("CreateKey: %v", err)
	}
	h.NewBlobKey = nil
	if err := h.CreateKey(Step{Path: "/k", Blob: true}); err == nil || !strings.Contains(err.Error(), "no code") {
		t.Errorf("CreateKey without a writer: %v", err)
	}
	h.NewKey = func(string) error { return nil }
	if err := h.CreateKey(Step{Path: "/k"}); err == nil {
		t.Error("CreateKey of a key that was not written")
	}
	if err := h.CopyBinary(Step{Path: "/x/m", Src: filepath.Join(h.Root, "missing")}); err == nil {
		t.Error("CopyBinary of a missing program")
	}
	src := writeTemp(t, t.TempDir(), "m", "p")
	if err := h.CopyBinary(Step{Path: "/missing/m", Src: src}); err == nil {
		t.Error("CopyBinary into a missing folder")
	}
	if err := h.CopyBinary(Step{Path: "/x/y", Src: src, Mode: 0o755}); err == nil {
		t.Error("CopyBinary over a folder")
	}
	if entries, _ := os.ReadDir(h.real("/x")); len(entries) != 1 {
		t.Errorf("a failed copy left its file: %d entries", len(entries))
	}
	if cfg, err := h.ServiceConfig("mirror"); cfg != nil || err != nil {
		t.Error("ServiceConfig")
	}
	if err := h.Service(Step{}); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("Service: %v", err)
	}
}

func TestOSHostFindTool(t *testing.T) {
	h := tempHost(t)
	dir := filepath.Join(h.Root, "bin")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]fs.FileMode{"open": 0o777, "plain": 0o644, "good": 0o755} {
		p := writeTemp(t, dir, name, "#")
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	got, err := h.FindTool("/bin/missing", "/bin", "/bin/open", "/bin/plain", "/bin/good")
	if got != "/bin/good" || err != nil {
		t.Errorf("FindTool: %q %v", got, err)
	}
	h.RootUID = os.Getuid() + 1
	if _, err := h.FindTool("/bin/good"); err == nil || !strings.Contains(err.Error(), "belongs to root") {
		t.Errorf("FindTool took a program of another owner: %v", err)
	}
}

func TestOSHostCheckExisting(t *testing.T) {
	h := tempHost(t)
	writeTemp(t, h.Root, "ok", "")
	writeTemp(t, h.Root, "open", "")
	if err := os.Chmod(filepath.Join(h.Root, "open"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("ok", filepath.Join(h.Root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := h.CheckExisting(Step{Path: "/ok", Owner: linuxUser}); err != nil {
		t.Error(err)
	}
	for path, want := range map[string]string{"/open": "lets the group or others write", "/link": "symbolic link",
		"/missing": "no such file"} {
		if err := h.CheckExisting(Step{Path: path}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", path, err, want)
		}
	}
	if err := h.CheckExisting(Step{Path: "/ok", Owner: "nobody2"}); err == nil {
		t.Error("CheckExisting with an unknown owner")
	}
	// The root folder of the system belongs to root, which is neither the test nor its trusted owner here.
	if os.Getuid() != 0 {
		other := &OSHost{RootUID: os.Getuid() + 1}
		if err := other.CheckExisting(Step{Path: "/"}); err == nil || !strings.Contains(err.Error(), "belongs to") {
			t.Errorf("CheckExisting of a folder of root: %v", err)
		}
	}
}

func TestOSHostRun(t *testing.T) {
	h := NewOSHost(nil, []string{"LC_ALL=C"})
	tru, errTrue := exec.LookPath("true")
	fal, errFalse := exec.LookPath("false")
	if errTrue != nil || errFalse != nil {
		t.Skip("no true and false programs")
	}
	if err := h.Run([]string{tru}); err != nil {
		t.Error(err)
	}
	var exit *ExitError
	if err := h.Run([]string{fal, "--ignored"}); !errors.As(err, &exit) || exit.Code != 1 || exit.Program != "false" {
		t.Errorf("Run false: %v", err)
	}
	if err := h.Run([]string{filepath.Join(t.TempDir(), "missing")}); err == nil || errors.As(err, &exit) {
		t.Errorf("Run of a missing program: %v", err)
	}
}

// recordHost runs the steps of a plan on the files below a temporary root and records the programs instead of
// running them.
type recordHost struct {
	*OSHost
	ran []string
}

func (r *recordHost) Run(argv []string) error {
	r.ran = append(r.ran, strings.Join(argv, " "))
	if len(argv) > 1 && argv[1] == "print" {
		// launchd knows no daemon here.
		return &ExitError{Program: "launchctl", Code: 113}
	}
	return nil
}

func (r *recordHost) FindTool(c ...string) (string, error) { return c[0], nil }

// TestInstallOnDisk applies the plans of a Linux server and of macOS below a temporary root and checks the files,
// then removes them again: without --purge the data stays, with it everything goes.
func TestInstallOnDisk(t *testing.T) {
	for _, m := range []Mode{LinuxSystem, Darwin} {
		t.Run(m.String(), func(t *testing.T) {
			h := &recordHost{OSHost: tempHost(t)}
			l := mustLayout(m)
			exe := writeTemp(t, t.TempDir(), "mirror", "program")
			for _, dir := range []string{"/etc/systemd/system", "/Library/LaunchDaemons", "/Library/Logs"} {
				if err := os.MkdirAll(h.real(dir), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			writeTemp(t, h.real("/etc"), "passwd", "mirror:x:990:990::/var/lib/mirror:/usr/sbin/nologin\n")
			o := Options{Executable: exe, DefaultConfig: testDefaults}
			p, err := Install(l, h, o)
			if err != nil {
				t.Fatal(err)
			}
			if err := p.Apply(h, &strings.Builder{}); err != nil {
				t.Fatal(err)
			}
			for path, want := range map[string]fs.FileMode{l.Key: 0o600, l.Config: 0o640, l.Data: 0o700,
				l.Binary: 0o755, l.Unit: 0o644} {
				if got := modeOf(t, h.OSHost, path); got != want {
					t.Errorf("%s: mode %04o, want %04o", path, got, want)
				}
			}
			again, err := Install(l, h, o)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range again.Steps {
				if s.Keep == "" && s.Kind != Run {
					t.Errorf("second run changes %q", s)
				}
			}
			removeOnDisk(t, h, l)
		})
	}
}

// TestCreateKeyNoFollow checks that the owner of a key is set on the key, not on the target of a link that
// replaced it.
func TestCreateKeyNoFollow(t *testing.T) {
	h := tempHost(t)
	target := writeTemp(t, h.Root, "target", "")
	h.NewKey = func(p string) error { return os.Symlink(target, p) }
	err := h.CreateKey(Step{Path: "/k", Mode: 0o600})
	if !errors.Is(err, syscall.ELOOP) {
		t.Errorf("CreateKey through a link: %v", err)
	}
}

// removeOnDisk removes an installation without and then with --purge: the key stays first and goes then.
func removeOnDisk(t *testing.T, h *recordHost, l Layout) {
	t.Helper()
	for _, purge := range []bool{false, true} {
		p, err := Uninstall(l, h, purge, "")
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Apply(h, &strings.Builder{}); err != nil {
			t.Fatal(err)
		}
		if ok, _ := h.Exists(l.Key); ok == purge {
			t.Errorf("purge %v: the key exists: %v", purge, ok)
		}
	}
	for _, gone := range []string{l.Binary, l.Unit, l.Data, l.ConfigDir} {
		if ok, _ := h.Exists(gone); ok {
			t.Errorf("%s left after --purge", gone)
		}
	}
}

// TestCopyBinaryAfterStoppedRun checks that a file left by a copy that stopped does not block the next one.
func TestCopyBinaryAfterStoppedRun(t *testing.T) {
	h := tempHost(t)
	writeTemp(t, h.Root, "m.new", "left")
	src := writeTemp(t, t.TempDir(), "m", "program")
	if err := h.CopyBinary(Step{Path: "/m", Src: src, Mode: 0o755}); err != nil {
		t.Fatalf("CopyBinary after a stopped run: %v", err)
	}
	if data, _ := os.ReadFile(h.real("/m")); string(data) != "program" {
		t.Errorf("program %q", data)
	}
}

// TestCheckExistingKey checks that a key in place must be whole, belong to the account of its step, and have its
// mode.
func TestCheckExistingKey(t *testing.T) {
	h := tempHost(t)
	other := &user.User{Uid: strconv.Itoa(os.Getuid() + 1)}
	users := map[string]*user.User{"root": {Uid: strconv.Itoa(os.Getuid())}, linuxUser: other}
	fakeAccounts(h, users, map[string]*user.Group{})
	key := func(name string, size int, mode fs.FileMode) string {
		p := filepath.Join(h.Root, name)
		if err := os.WriteFile(p, bytes.Repeat([]byte{7}, size), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return "/" + name
	}
	mine := Step{Kind: CreateKey, Mode: 0o600}
	for _, c := range []struct {
		step Step
		want string
	}{
		{Step{Path: key("whole", 32, 0o600)}, ""},
		{Step{Path: key("short", 31, 0o600)}, "has 31 bytes"},
		{Step{Path: key("shared", 32, 0o640)}, "mode 0640"},
		{Step{Path: key("theirs", 32, 0o600), Owner: linuxUser}, "belongs to user"},
	} {
		s := mine
		s.Path, s.Owner = c.step.Path, c.step.Owner
		err := h.CheckExisting(s)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", s.Path, err, c.want)
		}
	}
	if err := os.Mkdir(h.real("/folder"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := h.CheckExisting(Step{Kind: CreateKey, Path: "/folder", Mode: 0o700}); err == nil {
		t.Error("CheckExisting kept a folder as a key")
	}
}

func TestUserInfo(t *testing.T) {
	h := tempHost(t)
	if _, err := h.UserInfo(linuxUser); err == nil {
		t.Error("UserInfo without /etc/passwd")
	}
	if err := os.MkdirAll(h.real("/etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTemp(t, h.real("/etc"), "passwd", "root:x:0:0:root:/root:/bin/bash\n"+
		"mirror:x:990:990:mirror service:/var/lib/mirror:/usr/sbin/nologin\nbroken:x:id:1::/:/bin/sh\n")
	if u, err := h.UserInfo(linuxUser); err != nil || u.UID != 990 || u.Shell != "/usr/sbin/nologin" {
		t.Errorf("UserInfo: %+v %v", u, err)
	}
	if _, err := h.UserInfo("broken"); err == nil {
		t.Error("UserInfo of an id that is not a number")
	}
	if _, err := h.UserInfo("alice"); err == nil {
		t.Error("UserInfo of a missing account")
	}
}
