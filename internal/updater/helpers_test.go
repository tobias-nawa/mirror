// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package updater

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/installer"
	"github.com/tobias-nawa/mirror/internal/release"
	"github.com/tobias-nawa/mirror/internal/release/releasetest"
	"github.com/tobias-nawa/mirror/internal/releasefiles"
)

var testStart = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

// testDefaults is the part of the default config file that the installer sets.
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
`

// testHost is the disk of a test below a temporary folder, with the programs replaced: systemctl does nothing,
// and `mirror status` answers as status says.
type testHost struct {
	*installer.OSHost
	runs []string
	// status answers the n-th call of mirror status, from 1.
	status  func(n int) error
	nStatus int
	fail    map[string]error
	findErr error
	// before runs before the program of a line, such as "--user stop mirror.service", when set.
	before map[string]func()
}

func (h *testHost) Run(argv []string) error {
	line := strings.Join(argv[1:], " ")
	h.runs = append(h.runs, filepath.Base(argv[0])+" "+line)
	if f := h.before[line]; f != nil {
		f()
	}
	if len(argv) > 1 && argv[1] == "status" {
		h.nStatus++
		return h.status(h.nStatus)
	}
	return h.fail[line]
}

func (h *testHost) FindTool(candidates ...string) (string, error) { return candidates[0], h.findErr }

// env is an installation of mirror install with --user below a temporary folder, a release server, and a clock.
type env struct {
	t      *testing.T
	h      *testHost
	l      installer.Layout
	signer releasetest.Signer
	files  map[string][]byte // path on the server -> content
	short  map[string]bool   // paths whose answer ends before its length
	srv    *httptest.Server
	clock  time.Time
	c      Command
	member bool
	answer string
	tty    bool
}

func newEnv(t *testing.T) *env {
	t.Helper()
	key := func(p string) error { return os.WriteFile(p, make([]byte, 32), 0o600) }
	osh := installer.NewOSHost(key, nil)
	osh.Root, osh.NewBlobKey, osh.RootUID = t.TempDir(), key, os.Getuid()
	h := &testHost{OSHost: osh, status: func(int) error { return nil }, fail: map[string]error{},
		before: map[string]func(){}}
	l, err := installer.NewLayout(installer.LinuxUser, installer.SystemPaths{Home: "/srv/u", UID: 1000})
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(t.TempDir(), "mirror")
	if err := os.WriteFile(exe, []byte("old program"), 0o755); err != nil {
		t.Fatal(err)
	}
	plan, err := installer.Install(l, h, installer.Options{Executable: exe, DefaultConfig: testDefaults})
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Apply(h, io.Discard); err != nil {
		t.Fatal(err)
	}
	h.runs = nil
	e := &env{t: t, h: h, l: l, signer: releasetest.NewSigner(), files: map[string][]byte{}, short: map[string]bool{},
		clock: testStart}
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := e.files[r.URL.Path]
		if !ok || r.Header.Get("User-Agent") != "mirror" || r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
		if e.short[r.URL.Path] {
			w.Header().Set("Content-Length", strconv.Itoa(len(b)))
			b = b[:len(b)-3]
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(e.srv.Close)
	e.c = e.command()
	return e
}

func (e *env) command() Command {
	return Command{Version: "v0.4.1", Sequence: 10,
		Schema: func() (int, error) { return 23, nil },
		Settings: func(string) (Settings, error) {
			return Settings{Cooldown: 72 * time.Hour, Database: e.l.DataFile("mirror.db")}, nil
		},
		Ask: func() (io.Reader, bool) { return strings.NewReader(e.answer), e.tty },
		machine: func() (installer.Machine, error) {
			return installer.Machine{GOOS: "linux", Paths: installer.SystemPaths{Home: "/srv/u", UID: 1000},
				Exe: e.l.Binary, Host: e.h}, nil
		},
		check: func(in release.Input, st release.State, req release.Request) (release.Result, error) {
			return release.CheckWith(e.signer.Keys(), in, st, req)
		},
		online: func(tag string) (releasefiles.Source, error) {
			return releasefiles.Online{Client: e.srv.Client(), Base: e.srv.URL, Tag: tag}, nil
		},
		now:    func() time.Time { return e.clock },
		sleep:  func(d time.Duration) { e.clock = e.clock.Add(d) },
		member: func() bool { return e.member },
	}
}

func (e *env) real(p string) string { return e.h.Real(p) }

// program is the name of the program of a version for the system of the test.
func program(v string) string { return release.BinaryName(v, "linux", runtime.GOARCH) }

// rel is a release with the program "new program" that is out of its cooldown.
func rel(v string, seq uint64) releasetest.Release {
	return releasetest.Release{Version: v, Sequence: seq, Published: testStart.Add(-10 * 24 * time.Hour),
		Schema: 23, Files: map[string][]byte{program(v): []byte("new program " + v)}}
}

// publish serves the release as the newest one and under its tag.
func (e *env) publish(r releasetest.Release) releasetest.Files {
	files := e.signer.Folder(r, e.clock.Add(-time.Hour))
	for name, b := range files {
		e.files["/latest/download/"+name] = b
		e.files["/download/"+r.Version+"/"+name] = b
	}
	return files
}

// run runs the command and returns the exit code and both outputs.
func (e *env) run(args ...string) (int, string, string) {
	var out, errw strings.Builder
	code := e.c.Run(args, &out, &errw)
	return code, out.String(), errw.String()
}

func (e *env) read(p string) string {
	e.t.Helper()
	b, err := os.ReadFile(e.real(p))
	if err != nil {
		return "(missing)"
	}
	return string(b)
}

func (e *env) write(p, content string) {
	e.t.Helper()
	if err := os.WriteFile(e.real(p), []byte(content), 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) mkdir(p string) {
	e.t.Helper()
	if err := os.MkdirAll(e.real(p), 0o700); err != nil {
		e.t.Fatal(err)
	}
}

var errNoAnswer = errors.New("exit status 5")
