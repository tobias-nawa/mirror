// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"context"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/cache"
	"github.com/tobias-nawa/mirror/internal/service/storage"
	"github.com/tobias-nawa/mirror/internal/store"
)

// TestPullRecordsTheUse: a pull stores the blob with its use by the mirror, so getStorage counts it for the mirror;
// a blob that went missing is stored again by the next pull; a serve within cache.Step of the last record writes
// nothing, and a later one is written by the flush when the core closes.
func TestPullRecordsTheUse(t *testing.T) {
	e := newE2E(t, "npm", npmWorld{}, nil)
	w := e.w
	pkg, v := w.pkg("demo"), w.version("1.0.0")
	data := w.content(pkg, v, "a")
	w.publish(e.up, pkg, []release{{v, old, data, false}})
	e.want(w.file(pkg, v), http.StatusOK, "")
	ops, ctx, who := e.storageOps()
	view, err := ops.GetStorage(ctx, who)
	if err != nil {
		t.Fatal(err)
	}
	size := int64(len(data))
	if len(view.Mirrors) != 1 || view.Mirrors[0].Mirror != "main" || view.Mirrors[0].Blobs != 1 ||
		view.Mirrors[0].UsedBytes != size || view.Cache.Blobs != 1 || view.Cache.UsedBytes != size {
		t.Fatalf("getStorage after a pull = %+v", view)
	}
	sum := sha256Hex(data)
	e.wantServed(sum, e2eNow)
	e.removeBlobs()
	e.want(w.file(pkg, v), http.StatusOK, "")
	view, err = ops.GetStorage(ctx, who)
	if err != nil || view.Cache.Blobs != 1 || view.Cache.UsedBytes != size {
		t.Errorf("getStorage after the file was fetched again = %+v, %v", view, err)
	}
	e.later.Store(int64(cache.Step - time.Second))
	e.want(w.file(pkg, v), http.StatusOK, "")
	e.later.Store(int64(cache.Step))
	e.want(w.file(pkg, v), http.StatusOK, "")
	e.wantServed(sum, e2eNow)
	if err := e.core.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.wantServed(sum, e2eNow.Add(cache.Step))
}

// wantServed checks the last serve of the use of the blob sum by the mirror main.
func (e *e2e) wantServed(sum string, at time.Time) {
	e.t.Helper()
	uses, err := e.st.BlobUses(context.Background(), store.BlobUseQuery{SHA256: sum, Limit: 10})
	if err != nil || len(uses) != 1 || uses[0].Mirror != "main" || !uses[0].LastServed.Equal(at) {
		e.t.Errorf("uses = %+v, %v; want main last served at %v", uses, err, at)
	}
}

// storageOps returns the storage operations of an API on the node of e and a machine token with the scopes of
// getStorage.
func (e *e2e) storageOps() (*storage.Ops, context.Context, service.APICaller) {
	e.t.Helper()
	ctx := service.WithClientAddress(context.Background(), netip.MustParseAddr("192.0.2.1"))
	api, err := service.NewAPI(service.APIOptions{Store: e.st, Accounts: e.accounts, Audit: e.log,
		Settings: e.settings, Blobs: e.blobs, NodeID: "node-1", Now: func() time.Time { return e2eNow }})
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = api.Close(context.Background()) })
	operator := auth.LocalActor("root").From(auth.Origin{Notes: []auth.Note{{Name: "uid", Value: "0"},
		{Name: "pid", Value: "1"}}})
	// An API outside setup mode needs a user.
	if _, err := e.accounts.CreateUser(ctx, operator, auth.NewUser{Name: "alice", Role: auth.Admin,
		Password: "correct horse battery staple"}); err != nil {
		e.t.Fatal(err)
	}
	tk, err := e.accounts.CreateToken(ctx, operator, auth.TokenRequest{Kind: auth.APIToken, Name: "storage",
		Machine: true, Scopes: []auth.Scope{auth.StatusRead, auth.CacheWrite}, Port: auth.AdminPort})
	if err != nil {
		e.t.Fatal(err)
	}
	who, err := api.Authenticate(ctx, service.Credentials{Port: service.AdminAPIPort,
		Authorization: []string{"Bearer " + tk.Secret.Reveal()}})
	if err != nil {
		e.t.Fatal(err)
	}
	return storage.New(api), ctx, who
}
