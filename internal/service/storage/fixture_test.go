// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/cache"
	"github.com/tobias-nawa/mirror/internal/store"
)

var start = time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)

// fixture is a node with the mirrors npm-main and pypi-main, a storage folder, and tokens: admin holds every scope
// of storage and quarantine, status holds status.read, and nobody holds none of them.
type fixture struct {
	t        testing.TB
	ctx      context.Context
	st       *store.Store
	blobs    *blob.Store
	dir      string
	api      *service.API
	ops      *Ops
	logs     bytes.Buffer
	settings *config.Settings
	tokens   int
	m        *auth.Manager
	log      *audit.Log

	admin, status, nobody service.APICaller
}

func newFixture(t testing.TB) *fixture {
	t.Helper()
	f := &fixture{t: t}
	f.ctx = service.WithClientAddress(context.Background(), netip.MustParseAddr("192.0.2.1"))
	dir := t.TempDir()
	key := filepath.Join(dir, "database.key")
	if err := store.CreateKey(key); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "db", "mirror.db"), key, store.Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	f.dir = filepath.Join(dir, "storage")
	if f.blobs, err = blob.Open(f.dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.blobs.Close() })
	f.st = st
	log, err := audit.New(f.ctx, st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	m, err := auth.NewManager(st, auth.DefaultSettings(), service.AuthAudit(log))
	if err != nil {
		t.Fatal(err)
	}
	f.settings = config.Defaults()
	f.settings.Mirrors = map[string]*config.Mirror{"npm-main": {Type: "npm"}, "pypi-main": {Type: "pypi"}}
	f.m, f.log = m, log
	// A user ends setup mode, in which the API takes no token.
	if _, err := m.CreateUser(f.ctx, operator(), auth.NewUser{Name: "alice", Role: auth.Admin,
		Password: "correct horse battery staple"}); err != nil {
		t.Fatal(err)
	}
	f.api = f.newAPI(st, m, log, f.blobs)
	f.ops = New(f.api)
	f.admin = f.machine(m, auth.StatusRead, auth.CacheWrite, auth.QuarantineRead, auth.QuarantineWrite)
	f.status = f.machine(m, auth.StatusRead)
	f.nobody = f.machine(m, auth.SettingsRead)
	return f
}

func (f *fixture) newAPI(st *store.Store, m *auth.Manager, log *audit.Log, blobs *blob.Store) *service.API {
	f.t.Helper()
	opts := service.APIOptions{Store: st, Accounts: m, Audit: log, Settings: f.settings,
		NodeID: "node-1", Blobs: blobs, Now: func() time.Time { return start },
		Logger: slog.New(slog.NewTextHandler(&f.logs, nil))}
	if blobs != nil {
		now := func() time.Time { return start }
		opts.Evictor = cache.NewEvictor(cache.EvictorOptions{Store: st, Blobs: blobs, Log: log,
			Uses: cache.New(st, now), Settings: func() *config.Settings { return f.settings }, Now: now})
	}
	api, err := service.NewAPI(opts)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = api.Close(context.Background()) })
	return api
}

// newAPIWithout is an API of the same node without a storage folder.
func (f *fixture) newAPIWithout() *service.API { return f.newAPI(f.st, f.m, f.log, nil) }

func operator() auth.Actor {
	return auth.LocalActor("root").From(auth.Origin{Notes: []auth.Note{{Name: "uid", Value: "0"},
		{Name: "pid", Value: "1"}}})
}

func (f *fixture) machine(m *auth.Manager, scopes ...auth.Scope) service.APICaller {
	f.t.Helper()
	f.tokens++
	name := "token-" + strconv.Itoa(f.tokens)
	tk, err := m.CreateToken(f.ctx, operator(), auth.TokenRequest{Kind: auth.APIToken, Name: name,
		Machine: true, Scopes: scopes, Port: auth.AdminPort})
	if err != nil {
		f.t.Fatal(err)
	}
	who, err := f.api.Authenticate(f.ctx, service.Credentials{Port: service.AdminAPIPort,
		Authorization: []string{"Bearer " + tk.Secret.Reveal()}})
	if err != nil {
		f.t.Fatal(err)
	}
	return who
}

// sumOf is the sha256 of data in hex.
func sumOf(data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}

// record stores the hash record of a file of npm package pkg with the bytes data.
func (f *fixture) record(pkg, version, file string, data []byte) string {
	f.t.Helper()
	r := store.HashRecord{HashKey: store.HashKey{Type: "npm", Package: pkg, Version: version, File: file},
		Size: int64(len(data)), FirstSeen: start, Source: store.FromUpstream}
	r.SHA256 = sha256.Sum256(data)
	if err := f.st.WriteAgreed(f.ctx, func(a *store.Agreed) error { return a.PutHashRecord(f.ctx, r) }); err != nil {
		f.t.Fatal(err)
	}
	return sumOf(data)
}

// cached stores data as a blob of this node that mirror uses, last served at served.
func (f *fixture) cached(mirror string, data []byte, served time.Time) string {
	f.t.Helper()
	sum := sumOf(data)
	if err := f.st.PutBlob(f.ctx, sum, int64(len(data)), start); err != nil {
		f.t.Fatal(err)
	}
	if err := f.st.PutBlobUse(f.ctx, mirror, sum, start, served); err != nil {
		f.t.Fatal(err)
	}
	return sum
}

// quarantined puts data in quarantine/ of this node with a quarantine mark for pkg 1.0.0 and returns its name.
func (f *fixture) quarantined(pkg string, data []byte) string {
	f.t.Helper()
	d, _ := blob.ParseDigest(sumOf(data))
	if _, _, err := f.blobs.Write(bytes.NewReader(data), blob.WriteOptions{MaxSize: 1 << 20, Expect: d}); err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.blobs.Quarantine(f.ctx, d); err != nil {
		f.t.Fatal(err)
	}
	f.mark(pkg, data)
	if err := f.st.PutQuarantineFile(f.ctx, store.QuarantineFile{SHA256: d.String(), Cause: store.CauseMalware,
		MovedAt: start}); err != nil {
		f.t.Fatal(err)
	}
	return d.String()
}

// mark stores a quarantine mark of data for pkg 1.0.0.
func (f *fixture) mark(pkg string, data []byte) {
	f.t.Helper()
	m := store.QuarantineMark{SHA256: sha256.Sum256(data), Type: "npm", Package: pkg, Version: "1.0.0",
		Report: "MAL-2026-1", MarkedAt: start}
	err := f.st.WriteAgreed(f.ctx, func(a *store.Agreed) error {
		_, err := a.PutQuarantineMark(f.ctx, m)
		return err
	})
	if err != nil {
		f.t.Fatal(err)
	}
}

// damage overwrites the copy in quarantine of sum, so it no longer matches its name.
func (f *fixture) damage(sum string) {
	f.t.Helper()
	p := filepath.Join(f.dir, "quarantine", "sha256", sum[:2], sum)
	if err := os.WriteFile(p, []byte("other bytes"), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

// query parses raw with the parameters of an operation.
func (f *fixture) query(raw string, params []string) service.Query {
	f.t.Helper()
	q, err := service.ParseQuery(raw, params...)
	if err != nil {
		f.t.Fatal(err)
	}
	return q
}

// code returns the problem code of err, or "" for nil.
func code(err error) string {
	if err == nil {
		return ""
	}
	return service.AsProblem(err).Code
}

// lastAudit returns the newest audit log entry.
func (f *fixture) lastAudit() store.AuditEntry {
	f.t.Helper()
	rows, err := f.st.AuditEntries(f.ctx, store.AuditFilter{}, store.AuditPage{Limit: 1})
	if err != nil || len(rows) == 0 {
		f.t.Fatalf("no audit entry: %v", err)
	}
	return rows[0]
}
