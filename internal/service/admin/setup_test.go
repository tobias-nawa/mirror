// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package admin

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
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
	st := openCopy(t, filepath.Join(dir, "db", "mirror.db"), key)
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

// TestAuthenticateBeforeSetup: the admin routes reach the checks of the API, which refuses every call on a
// database without users until the setup is done.
func TestAuthenticateBeforeSetup(t *testing.T) {
	t.Parallel()
	o := New(freshAPI(t, nil))
	cred := Credentials{Port: AdminPort, Authorization: []string{"Bearer x"}}
	if _, err := o.Authenticate(addr(), cred); AsProblem(err).Code != service.ProblemSetupMode {
		t.Errorf("Authenticate: %v", err)
	}
}
