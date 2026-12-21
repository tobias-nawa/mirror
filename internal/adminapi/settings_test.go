// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminapi

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/admin"
)

// setFake is the part of fakeCore for pins, settings, and private namespaces.
type setFake struct {
	pin      admin.PinView
	ns       admin.Namespace
	settings admin.SettingsView
	id       string
	ifMatch  []string
	pinReq   admin.PinRequest
	nsReq    admin.NamespaceRequest
	patch    string
}

func (f *fakeCore) ListPins(context.Context, admin.Caller, admin.Query) (admin.PinPage, error) {
	return admin.PinPage{Items: []admin.PinView{f.set.pin}, Next: "n"}, f.readErr
}

func (f *fakeCore) GetPin(_ context.Context, _ admin.Caller, id string) (admin.PinView, error) {
	f.set.id = id
	return f.set.pin, f.readErr
}

func (f *fakeCore) CreatePin(_ context.Context, _ admin.Caller, body func(*admin.PinRequest) error) (admin.PinView,
	error) {
	if err := body(&f.set.pinReq); err != nil {
		return admin.PinView{}, err
	}
	return f.set.pin, f.readErr
}

func (f *fakeCore) DeletePin(_ context.Context, _ admin.Caller, id string, ifMatch []string) error {
	f.set.id, f.set.ifMatch = id, ifMatch
	return f.readErr
}

func (f *fakeCore) ListSettings(context.Context, admin.Caller, admin.Query) (admin.SettingsView, error) {
	return f.set.settings, f.readErr
}

func (f *fakeCore) UpdateSettings(_ context.Context, _ admin.Caller, ifMatch []string,
	body func() ([]byte, error)) (admin.SettingsView, error) {
	f.set.ifMatch = ifMatch
	b, err := body()
	if err != nil {
		return admin.SettingsView{}, err
	}
	f.set.patch = string(b)
	return f.set.settings, f.readErr
}

func (f *fakeCore) ListNamespaces(context.Context, admin.Caller, admin.Query) (admin.NamespacePage, error) {
	return admin.NamespacePage{Items: []admin.Namespace{f.set.ns}}, f.readErr
}

func (f *fakeCore) GetNamespace(_ context.Context, _ admin.Caller, id string) (admin.Namespace, error) {
	f.set.id = id
	return f.set.ns, f.readErr
}

func (f *fakeCore) CreateNamespace(_ context.Context, _ admin.Caller, body func(*admin.NamespaceRequest) error) (
	admin.Namespace, error) {
	if err := body(&f.set.nsReq); err != nil {
		return admin.Namespace{}, err
	}
	return f.set.ns, f.readErr
}

func (f *fakeCore) DeleteNamespace(_ context.Context, _ admin.Caller, id string, ifMatch []string) error {
	f.set.id, f.set.ifMatch = id, ifMatch
	return f.readErr
}

func TestSettingsRoutes(t *testing.T) {
	at := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	f := &fakeCore{set: setFake{
		pin: admin.PinView{ID: "3", Mirror: "m", Package: "p", Source: "database", PinnedBy: "token:a",
			PinnedAt: at, ETag: `"p"`},
		ns: admin.Namespace{ID: "5", Type: "npm", Namespace: "@a/*", Source: "database", ETag: `"n"`},
		settings: admin.SettingsView{Settings: map[string]admin.Setting{"policy.cooldown": {Value: "7d",
			Source: "default", Kind: "agreed", Class: "live", Writable: true}}, ETag: `"s"`}}}
	h := Handler(Routes(f, Options{}), nil)
	pin := `{"id":"3","mirror":"m","package":"p","source":"database","pinned_by":"token:a",` +
		`"pinned_at":"2026-12-22T00:00:00Z","etag":"\"p\""}`
	ns := `{"id":"5","type":"npm","namespace":"@a/*","source":"database","etag":"\"n\""}`
	set := `{"settings":{"policy.cooldown":{"value":"7d","source":"default","kind":"agreed","class":"live",` +
		`"writable":true}}}`
	for _, c := range []struct {
		w    *httptest.ResponseRecorder
		want string
	}{
		{serve(h, "GET", "/api/v1/pins?mirror=m"), `200   {"items":[` + pin + `],"next_cursor":"n"}`},
		{serve(h, "GET", "/api/v1/pins/3"), `200  "p" ` + pin},
		{send(h, "POST", "/api/v1/pins", "application/json", `{"mirror":"m","package":"p","version":"1"}`),
			`201 /api/v1/pins/3 "p" ` + pin},
		{serve(h, "DELETE", "/api/v1/pins/3", "If-Match", `"p"`), "204   "},
		{serve(h, "GET", "/api/v1/private-namespaces?type=npm"), `200   {"items":[` + ns + `]}`},
		{serve(h, "GET", "/api/v1/private-namespaces/5"), `200  "n" ` + ns},
		{send(h, "POST", "/api/v1/private-namespaces", "application/json", `{"type":"npm","namespace":"@a/*"}`),
			`201 /api/v1/private-namespaces/5 "n" ` + ns},
		{serve(h, "DELETE", "/api/v1/private-namespaces/5", "If-Match", `"n"`), "204   "},
		{serve(h, "GET", "/api/v1/settings?prefix=policy"), `200  "s" ` + set},
		{send(h, "PATCH", "/api/v1/settings", "application/merge-patch+json", `{"policy.cooldown":"8d"}`,
			"If-Match", `"s"`), `200  "s" ` + set},
	} {
		if got := answerOf(c.w); got != c.want {
			t.Errorf("%s\nwant\n%s", got, c.want)
		}
	}
	if f.set.pinReq.Version != "1" || f.set.nsReq.Namespace != "@a/*" || f.set.patch != `{"policy.cooldown":"8d"}` ||
		f.set.id != "5" || len(f.set.ifMatch) != 1 {
		t.Errorf("the core got %+v", f.set)
	}
}

func TestSettingsRoutesFail(t *testing.T) {
	f := &fakeCore{readErr: admin.NewProblem(admin.ProblemNotFound, "d")}
	h := Handler(Routes(f, Options{}), nil)
	for _, c := range []struct {
		w    *httptest.ResponseRecorder
		code int
	}{
		{serve(h, "GET", "/api/v1/pins"), 404},
		{serve(h, "GET", "/api/v1/pins/3"), 404},
		{send(h, "POST", "/api/v1/pins", "application/json", `{"mirror":"m","package":"p"}`), 404},
		{send(h, "POST", "/api/v1/pins", "application/json", `{"zz":1}`), 400},
		{serve(h, "DELETE", "/api/v1/pins/3"), 404},
		{serve(h, "GET", "/api/v1/private-namespaces"), 404},
		{serve(h, "GET", "/api/v1/private-namespaces/5"), 404},
		{send(h, "POST", "/api/v1/private-namespaces", "application/json", `{"type":"npm","namespace":"a"}`), 404},
		{send(h, "POST", "/api/v1/private-namespaces", "text/plain", `{}`), 415},
		{serve(h, "DELETE", "/api/v1/private-namespaces/5"), 404},
		{serve(h, "GET", "/api/v1/settings"), 404},
		{send(h, "PATCH", "/api/v1/settings", "application/merge-patch+json", `{"a":1}`), 404},
		{send(h, "PATCH", "/api/v1/settings", "application/json", `{"a":1}`), 415},
	} {
		if c.w.Code != c.code {
			t.Errorf("%d, want %d: %s", c.w.Code, c.code, c.w.Body)
		}
	}
}
