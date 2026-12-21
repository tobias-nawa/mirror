// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// fastParams keep the tests quick; TestDefaultParams checks the values of decision 0024.
var fastParams = HashParams{Memory: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}

// strongPassword passes every rule of a new password.
const strongPassword = "correct horse battery staple"

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

type fixture struct {
	m     *Manager
	st    *store.Store
	rec   *recorder
	clock *clock
	ctx   context.Context
	root  Actor
}

// recorder is the Auditor of the tests. It keeps the records of the current run and fails the failAt-th call of
// the run, when failAt is set, as an audit log that cannot be written fails.
type recorder struct {
	records []Record
	calls   int
	failAt  int
}

var errRecord = errors.New("the audit log cannot be written")

func (r *recorder) Record(_ context.Context, _ *store.AuditWriter, rec Record) error {
	r.calls++
	if r.calls == r.failAt {
		return errRecord
	}
	r.records = append(r.records, rec)
	return nil
}

// start begins a run that fails at the failAt-th call; 0 fails none.
func (r *recorder) start(failAt int) { r.records, r.calls, r.failAt = nil, 0, failAt }

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	key := filepath.Join(dir, "database.key")
	if err := store.CreateKey(key); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "data", "mirror.db"), key, store.Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	rec := &recorder{}
	m, err := NewManager(st, DefaultSettings(), rec)
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	m.now, m.params, m.floor = c.now, fastParams, fastParams
	return &fixture{m: m, st: st, rec: rec, clock: c, ctx: context.Background(), root: LocalActor("root")}
}

// user creates a local user and returns the person of a session of that user.
func (f *fixture) user(t *testing.T, name string, role Role) Person {
	t.Helper()
	id, err := f.m.CreateUser(f.ctx, f.root, NewUser{Name: name, Role: role, Password: strongPassword})
	if err != nil {
		t.Fatalf("CreateUser %s: %v", name, err)
	}
	return Person{ID: id, Name: name, Role: role}
}

// testAddr is the client address of the logins of the tests.
var testAddr = netip.MustParseAddr("192.0.2.1")

// login logs name in on port from testAddr and returns the person.
func (f *fixture) login(port Port, name, pw string) (Person, error) {
	p, _, err := f.m.Login(f.ctx, Origin{Port: port, Address: testAddr}, name, pw)
	return p, err
}

func (f *fixture) token(t *testing.T, by Actor, req TokenRequest) IssuedToken {
	t.Helper()
	if req.Name == "" {
		req.Name = "ci-runner-1"
	}
	tk, err := f.m.CreateToken(f.ctx, by, req)
	if err != nil {
		t.Fatalf("CreateToken %+v: %v", req, err)
	}
	return tk
}

// countEqual replaces the comparison of secrets with one that counts its calls and the lengths it compared.
func countEqual(t *testing.T) *[]int {
	t.Helper()
	var calls []int
	orig := equal
	equal = func(a, b []byte) bool {
		calls = append(calls, len(a), len(b))
		return orig(a, b)
	}
	t.Cleanup(func() { equal = orig })
	return &calls
}
