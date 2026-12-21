// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminapi

import (
	"context"
	"reflect"
	"slices"
	"testing"

	"github.com/tobias-nawa/mirror/internal/service/admin"
)

// miFake records what the mirror routes passed to the core.
type miFake struct {
	view    admin.MirrorConfig
	create  admin.MirrorCreate
	patch   admin.MirrorPatch
	name    string
	ifMatch []string
}

func (f *fakeCore) MirrorConfig(_ context.Context, _ admin.Caller, name string) (admin.MirrorConfig, error) {
	f.mi.name = name
	return f.mi.view, f.readErr
}

func (f *fakeCore) CreateMirror(_ context.Context, _ admin.Caller, body func(*admin.MirrorCreate) error) (
	admin.MirrorConfig, error) {
	if err := body(&f.mi.create); err != nil {
		return admin.MirrorConfig{}, err
	}
	return f.mi.view, f.readErr
}

func (f *fakeCore) UpdateMirror(_ context.Context, _ admin.Caller, name string, ifMatch []string,
	body func(*admin.MirrorPatch) error) (admin.MirrorConfig, error) {
	f.mi.name, f.mi.ifMatch = name, ifMatch
	if err := body(&f.mi.patch); err != nil {
		return admin.MirrorConfig{}, err
	}
	return f.mi.view, f.readErr
}

func (f *fakeCore) DeleteMirror(_ context.Context, _ admin.Caller, name string, ifMatch []string) error {
	f.mi.name, f.mi.ifMatch = name, ifMatch
	return f.readErr
}

func TestMirrorRoutes(t *testing.T) {
	f := &fakeCore{mi: miFake{view: admin.MirrorConfig{Name: "npm-main", Type: "npm", ETag: `"m"`}}}
	h := Handler(Routes(f, Options{}), nil)
	for _, c := range []struct {
		w    string
		want string
	}{
		{answerOf(serve(h, "GET", "/api/v1/mirrors/npm-main/config")), `200  "m" `},
		{answerOf(send(h, "POST", "/api/v1/mirrors", "application/json", `{"name":"npm-main","type":"npm",`+
			`"upstream":"https://registry.npmjs.org/","upstream_secret":"s","pull_without_token":false,`+
			`"upstream_file_hosts":["a.example"],"policy":{"cooldown":"7d"},"cache":{"mode":"keep"}}`)),
			`201 /api/v1/mirrors/npm-main/config "m" `},
		{answerOf(send(h, "PATCH", "/api/v1/mirrors/npm-main/config", "application/merge-patch+json",
			`{"upstream":"https://b.example/","upstream_private_host":null,"upstream_secret":null}`,
			"If-Match", `"m"`)), `200  "m" `},
		{answerOf(serve(h, "DELETE", "/api/v1/mirrors/npm-main/config", "If-Match", `"m"`)), "204   "},
	} {
		if len(c.w) < len(c.want) || c.w[:len(c.want)] != c.want {
			t.Errorf("%s\nwant the start\n%s", c.w, c.want)
		}
	}
	wantKeys := admin.MirrorKeys{"type": "npm", "upstream": "https://registry.npmjs.org/",
		"pull_without_token": false, "upstream_file_hosts": []string{"a.example"}, "policy.cooldown": "7d",
		"cache.mode": "keep"}
	if f.mi.create.Name != "npm-main" || *f.mi.create.Secret != "s" || !reflect.DeepEqual(f.mi.create.Keys, wantKeys) {
		t.Errorf("create: %+v", f.mi.create)
	}
	slices.Sort(f.mi.patch.Null)
	if !reflect.DeepEqual(f.mi.patch.Set, admin.MirrorKeys{"upstream": "https://b.example/"}) ||
		!slices.Equal(f.mi.patch.Null, []string{"upstream_private_host", "upstream_secret"}) ||
		f.mi.patch.Secret != nil || f.mi.name != "npm-main" || len(f.mi.ifMatch) != 1 {
		t.Errorf("patch: %+v %s %v", f.mi.patch, f.mi.name, f.mi.ifMatch)
	}
}

func TestMirrorRoutesFail(t *testing.T) {
	f := &fakeCore{readErr: admin.NewProblem(admin.ProblemNotFound, "d")}
	h := Handler(Routes(f, Options{}), nil)
	for _, c := range []struct {
		method, target, contentType, body, code, at string
		status                                      int
	}{
		{"GET", "/api/v1/mirrors/x/config", "", "", "not-found", "", 404},
		{"DELETE", "/api/v1/mirrors/x/config", "", "", "not-found", "", 404},
		{"POST", "/api/v1/mirrors", "application/json", `{"name":1}`, "invalid-request", "/name", 400},
		{"POST", "/api/v1/mirrors", "application/json", `{"upstream_ca_file":"/etc/x"}`, "invalid-request",
			"/upstream_ca_file", 400},
		{"POST", "/api/v1/mirrors", "application/json", `{"policy":{"cooldown":null}}`, "invalid-request",
			"/policy/cooldown", 400},
		{"PATCH", "/api/v1/mirrors/x/config", "application/merge-patch+json", `{"type":"npm"}`, "invalid-request",
			"/type", 400},
		{"PATCH", "/api/v1/mirrors/x/config", "application/json", `{}`, "unsupported-media-type", "", 415},
	} {
		w := send(h, c.method, c.target, c.contentType, c.body)
		p := decodeProblem(t, w)
		if w.Code != c.status || p.Code != c.code || c.at != "" && (len(p.Errors) != 1 || p.Errors[0].Pointer != c.at) {
			t.Errorf("%s %s %s: %d %+v", c.method, c.target, c.body, w.Code, p)
		}
	}
}
