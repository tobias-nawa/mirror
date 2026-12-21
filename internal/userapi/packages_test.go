// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package userapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/user"
)

// pkFake is the part of fakeCore for the reads of packages: what the routes passed, and what the core answers.
type pkFake struct {
	mirror  string
	refs    []user.VersionRef
	pkg     user.PackageView
	version user.VersionDetail
	checks  []user.VersionCheck
	err     error
}

func (f *fakeCore) ListPackages(_ context.Context, _ user.Caller, mirror string, _ user.Query) (user.PackagePage,
	error) {
	f.pk.mirror = mirror
	return user.PackagePage{Items: []user.PackageView{f.pk.pkg}, Next: "n"}, f.pk.err
}

func (f *fakeCore) GetPackage(_ context.Context, _ user.Caller, mirror string, _ user.Query) (user.PackageView,
	error) {
	f.pk.mirror = mirror
	return f.pk.pkg, f.pk.err
}

func (f *fakeCore) ListVersions(_ context.Context, _ user.Caller, mirror string, _ user.Query) (user.VersionPage,
	error) {
	f.pk.mirror = mirror
	return user.VersionPage{Items: []user.VersionView{{Version: "1.0.0", Decision: f.pk.version.Decision}}},
		f.pk.err
}

func (f *fakeCore) GetVersion(_ context.Context, _ user.Caller, mirror string, _ user.Query) (user.VersionDetail,
	error) {
	f.pk.mirror = mirror
	return f.pk.version, f.pk.err
}

func (f *fakeCore) CheckVersions(_ context.Context, _ user.Caller, mirror string,
	body func(*[]user.VersionRef) error) ([]user.VersionCheck, error) {
	f.pk.mirror = mirror
	if err := body(&f.pk.refs); err != nil {
		return nil, err
	}
	return f.pk.checks, f.pk.err
}

func TestPackageRoutes(t *testing.T) {
	at := time.Date(2026, 12, 18, 14, 5, 0, 0, time.UTC)
	d := user.DecisionView{Serve: true, Code: "ok", Message: "served", DecidedAt: at}
	f := &fakeCore{pk: pkFake{pkg: user.PackageView{Mirror: "npm-main", Type: "npm", Name: "left-pad",
		MetadataFetched: at, NewestServed: "1.3.0"},
		version: user.VersionDetail{Mirror: "npm-main", Type: "npm", Package: "left-pad", Version: "1.3.0",
			Decision: d, Files: []user.FileView{{Path: "left-pad/-/left-pad-1.3.0.tgz", Size: 7, HasSize: true,
				Hashes: []user.HashView{{Algorithm: "sha512", Value: "x"}}, HashRecord: "ab", Cached: true},
				{Path: "b"}}, ExemptionID: "3", ExemptionExpires: at},
		checks: []user.VersionCheck{{Package: "a", Version: "1", Found: true, Decision: d}, {Package: "b",
			Version: "2"}}}}
	h := newTestHandler(f, nil)
	const pkg = `{"mirror":"npm-main","type":"npm","name":"left-pad","private_namespace":false,` +
		`"metadata_fetched_at":"2026-12-18T14:05:00Z","newest_served":"1.3.0"}`
	const dec = `{"result":"serve","code":"ok","message":"served","decided_at":"2026-12-18T14:05:00Z"}`
	cases := map[string]string{
		"GET /api/v1/mirrors/npm-main/packages":                  `200 {"items":[` + pkg + `],"next_cursor":"n"}`,
		"GET /api/v1/mirrors/npm-main/package?package=left-pad":  `200 ` + pkg,
		"GET /api/v1/mirrors/npm-main/versions?package=left-pad": `200 {"items":[{"version":"1.0.0","decision":` + dec + `}]}`,
		"GET /api/v1/mirrors/npm-main/version?package=a&version=1": `200 {"mirror":"npm-main","type":"npm",` +
			`"package":"left-pad","version":"1.3.0","decision":` + dec + `,"files":[{"path":` +
			`"left-pad/-/left-pad-1.3.0.tgz","size":7,"hashes":[{"algorithm":"sha512","value":"x"}],` +
			`"hash_record":"ab","cached":true,"quarantined":false},{"path":"b","hashes":[],"cached":false,` +
			`"quarantined":false}],"feed":{"listed":false},"exemption":{"id":"3","expires":"2026-12-18T14:05:00Z"}}`,
	}
	for target, want := range cases {
		method, path, _ := strings.Cut(target, " ")
		w := serve(h, method, path)
		if got := fmt.Sprintf("%d %s", w.Code, strings.TrimSpace(w.Body.String())); got != want {
			t.Errorf("%s:\n%s\nwant\n%s", target, got, want)
		}
	}
	w := post(h, "/api/v1/mirrors/npm-main/version-checks", "application/json",
		`{"items":[{"package":"a","version":"1"},{"package":"b","version":"2"}]}`)
	want := `200 {"items":[{"package":"a","version":"1","found":true,"decision":` + dec + `},` +
		`{"package":"b","version":"2","found":false}]}`
	if got := fmt.Sprintf("%d %s", w.Code, strings.TrimSpace(w.Body.String())); got != want ||
		len(f.pk.refs) != 2 || f.pk.mirror != "npm-main" {
		t.Errorf("checkVersions:\n%s\nwant\n%s\n%+v", got, want, f.pk)
	}
	if w := post(h, "/api/v1/mirrors/npm-main/version-checks", "application/json", `{"items":[{"pkg":1}]}`); w.Code != 400 {
		t.Errorf("a bad body: %d", w.Code)
	}
	f.pk.err = user.NewProblem(user.ProblemNotFound, "x")
	for _, path := range []string{"/packages", "/package?package=a", "/versions?package=a",
		"/version?package=a&version=1"} {
		if w := serve(h, "GET", "/api/v1/mirrors/m"+path); w.Code != 404 {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	f.pk.err = errors.New("disk")
	if w := post(h, "/api/v1/mirrors/m/version-checks", "application/json", `{"items":[]}`); w.Code != 500 {
		t.Errorf("checkVersions error: %d", w.Code)
	}
}

// FuzzCheckBody sends any body to checkVersions: the route passes the items it decoded to the core, or answers a
// problem of the body, and never panics.
func FuzzCheckBody(f *testing.F) {
	for _, s := range []string{`{"items":[{"package":"a","version":"1"}]}`, `{"items":[]}`, `{}`, `[]`,
		`{"items":[{"package":1}]}`, `{"items":[],"items":[]}`, `{"zz":1}`, "{\"items\":[{\"package\":\"\xff\"}]}",
		``} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		fc := &fakeCore{}
		w := post(newTestHandler(fc, nil), "/api/v1/mirrors/m/version-checks", "application/json", raw)
		switch w.Code {
		case http.StatusOK:
			var b checkBody
			if err := json.Unmarshal([]byte(raw), &b); err != nil || len(b.Items) != len(fc.pk.refs) {
				t.Errorf("%q decoded as %+v", raw, fc.pk.refs)
			}
		case http.StatusBadRequest, http.StatusRequestEntityTooLarge:
			if len(fc.pk.refs) != 0 {
				t.Errorf("%q: a refused body reached the core: %+v", raw, fc.pk.refs)
			}
		default:
			t.Errorf("%q: %d %s", raw, w.Code, w.Body)
		}
	})
}
