// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"errors"
	"strings"
)

// fakeHost is a machine in memory. Its maps say what exists; its fail map makes one method fail; calls records the
// changes in order.
type fakeHost struct {
	files    map[string][]byte
	users    map[string]bool
	groups   map[string]bool
	members  map[string]bool // "user group"
	services map[string]*ServiceConfig
	accounts map[string]UserInfo
	same     bool
	freeIDs  []int
	tools    map[string]bool // a candidate that is missing; every other one is found
	fail     map[string]error
	unsafe   map[string]bool // paths that CheckExisting refuses
	loaded   bool            // launchctl print finds the daemon
	calls    []string
}

func newFake() *fakeHost {
	return &fakeHost{files: map[string][]byte{}, users: map[string]bool{}, groups: map[string]bool{},
		members: map[string]bool{}, services: map[string]*ServiceConfig{},
		accounts: map[string]UserInfo{linuxUser: {UID: 990, Shell: "/usr/sbin/nologin"}}, tools: map[string]bool{}, fail: map[string]error{},
		unsafe: map[string]bool{}, freeIDs: []int{400, 399}}
}

var errFake = errors.New("fake failure")

func (f *fakeHost) err(method string) error { return f.fail[method] }

func (f *fakeHost) Exists(p string) (bool, error) {
	_, ok := f.files[p]
	return ok, f.err("Exists")
}

func (f *fakeHost) ReadFile(p string, _ int64) ([]byte, error) { return f.files[p], f.err("ReadFile") }

func (f *fakeHost) SameFile(string, string) (bool, error) { return f.same, f.err("SameFile") }

func (f *fakeHost) UserExists(n string) (bool, error) { return f.users[n], f.err("UserExists") }

func (f *fakeHost) GroupExists(n string) (bool, error) { return f.groups[n], f.err("GroupExists") }

func (f *fakeHost) InGroup(u, g string) (bool, error) { return f.members[u+" "+g], f.err("InGroup") }

func (f *fakeHost) FreeID(lo, hi int) (int, error) {
	if err := f.err("FreeID"); err != nil {
		return 0, err
	}
	for _, id := range f.freeIDs {
		if id >= lo && id <= hi {
			return id, nil
		}
	}
	return 0, errFake
}

func (f *fakeHost) FindTool(c ...string) (string, error) {
	if err := f.err("FindTool"); err != nil {
		return "", err
	}
	for _, p := range c {
		if !f.tools[p] {
			return p, nil
		}
	}
	return "", errFake
}

func (f *fakeHost) ServiceConfig(n string) (*ServiceConfig, error) {
	return f.services[n], f.err("ServiceConfig")
}

func (f *fakeHost) UserInfo(n string) (UserInfo, error) { return f.accounts[n], f.err("UserInfo") }

func (f *fakeHost) CheckExisting(s Step) error {
	if f.unsafe[s.Path] {
		return errFake
	}
	return nil
}

func (f *fakeHost) record(call string, err string) error {
	if e := f.err(err); e != nil {
		return e
	}
	f.calls = append(f.calls, call)
	return nil
}

func (f *fakeHost) MakeDir(s Step) error {
	f.files[s.Path] = nil
	return f.record("mkdir "+s.Path, "MakeDir")
}

func (f *fakeHost) WriteFile(s Step) error {
	f.files[s.Path] = s.Data
	return f.record("write "+s.Path, "WriteFile")
}

func (f *fakeHost) CreateKey(s Step) error {
	f.files[s.Path] = []byte("key")
	return f.record("key "+s.Path, "CreateKey")
}

func (f *fakeHost) CopyBinary(s Step) error {
	f.files[s.Path] = []byte("program")
	return f.record("copy "+s.Path, "CopyBinary")
}

func (f *fakeHost) Run(argv []string) error {
	if len(argv) > 1 {
		if e, ok := f.fail["Run "+argv[0]+" "+argv[1]]; ok {
			return e
		}
	}
	if e, ok := f.fail["Run "+argv[0]]; ok {
		return e
	}
	if len(argv) > 1 && argv[1] == "print" && !f.loaded {
		return &ExitError{Program: "launchctl", Code: 113}
	}
	return f.record("run "+strings.Join(argv, " "), "Run")
}

func (f *fakeHost) Service(s Step) error { return f.record("service "+s.String(), "Service") }

func (f *fakeHost) Remove(p string) error {
	delete(f.files, p)
	return f.record("remove "+p, "Remove")
}

func (f *fakeHost) Move(s Step) error {
	if s.Kind == Swap {
		f.files[s.Aside] = f.files[s.Path]
	}
	f.files[s.Path] = f.files[s.Src]
	delete(f.files, s.Src)
	return f.record("move "+s.Src+" "+s.Path, "Move")
}

func (f *fakeHost) RemoveAll(p string) error {
	for k := range f.files {
		if k == p || strings.HasPrefix(k, p+"/") || strings.HasPrefix(k, p+`\`) {
			delete(f.files, k)
		}
	}
	return f.record("removeall "+p, "RemoveAll")
}

// testDefaults is a default config file with every line that ConfigFile sets.
const testDefaults = `version = 1

[storage]
# dir = "mirror-data/storage"

[database]
# path = "mirror-data/mirror.db"
# key_file = "mirror-data/database.key"

[tls]
# ca_dir = "mirror-data/ca"

[host]
# example: socket_dir = "/run/mirror"
# example: group = "mirror-operators"
`

var testOptions = Options{Executable: "/build/mirror", DefaultConfig: testDefaults}

var testSystem = SystemPaths{Home: "/srv/alice", UID: 1000, ProgramFiles: `C:\Program Files`,
	ProgramData: `C:\ProgramData`, SystemDir: `C:\Windows\system32`}

func mustLayout(m Mode) Layout {
	l, err := NewLayout(m, testSystem)
	if err != nil {
		panic(err)
	}
	return l
}
