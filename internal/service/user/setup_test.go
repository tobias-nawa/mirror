// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package user

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// noAccounts knows no token.
type noAccounts struct{}

func (noAccounts) Authenticate(context.Context, string) (auth.Actor, error) {
	return auth.Actor{}, auth.ErrUnauthenticated
}

// freshAPI returns the API on a new database without users, which serves ca as its CA certificate.
func freshAPI(t *testing.T, ca []byte) *service.API {
	t.Helper()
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
	log, err := audit.New(context.Background(), st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	api, err := service.NewAPI(service.APIOptions{Store: st, Accounts: noAccounts{}, Audit: log,
		Settings: config.Defaults(), NodeID: "node-1", CACertificate: ca})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = api.Close(context.Background()) })
	return api
}

func addr() context.Context {
	return service.WithClientAddress(context.Background(), netip.MustParseAddr("192.0.2.1"))
}

// TestBeforeSetup: the routes reach the checks of the API. A request without a client address is refused, since
// its failures cannot be counted, and a database without users refuses every call until the setup is done.
func TestBeforeSetup(t *testing.T) {
	o := New(freshAPI(t, []byte("pem")))
	cred := Credentials{Port: UserPort, Authorization: []string{"Bearer x"}}
	if p := AsProblem(o.Public(context.Background(), cred)); p.Code != ProblemUnauthenticated {
		t.Errorf("Public without an address: %+v", p)
	}
	if p := AsProblem(o.Public(addr(), cred)); p.Code != service.ProblemSetupMode {
		t.Errorf("Public: %+v", p)
	}
	if _, err := o.Authenticate(addr(), cred); AsProblem(err).Code != service.ProblemSetupMode {
		t.Errorf("Authenticate: %v", err)
	}
}

// TestCACertificate: the CA certificate is public and served as given; a node without one refuses to serve it.
func TestCACertificate(t *testing.T) {
	if got, err := New(freshAPI(t, []byte("pem"))).CACertificate(addr()); err != nil || string(got) != "pem" {
		t.Errorf("CACertificate = %q, %v", got, err)
	}
	if _, err := New(freshAPI(t, nil)).CACertificate(addr()); AsProblem(err).Code != service.ProblemInternal {
		t.Errorf("no certificate: %v", err)
	}
}
