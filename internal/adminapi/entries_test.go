// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminapi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/admin"
)

// entryFake is the part of fakeCore for the entries: what the routes passed, and what the core answers.
type entryFake struct {
	page    admin.EntryPage
	entry   admin.EntryView
	req     admin.EntryRequest
	list    admin.EntryList
	id      string
	ifMatch []string
}

func (f *fakeCore) ListEntries(_ context.Context, _ admin.Caller, list admin.EntryList, _ admin.Query) (
	admin.EntryPage, error) {
	f.entries.list = list
	return f.entries.page, f.readErr
}

func (f *fakeCore) GetEntry(_ context.Context, _ admin.Caller, list admin.EntryList, id string) (admin.EntryView,
	error) {
	f.entries.list, f.entries.id = list, id
	return f.entries.entry, f.readErr
}

func (f *fakeCore) CreateEntry(_ context.Context, _ admin.Caller, list admin.EntryList,
	body func(*admin.EntryRequest) error) (admin.EntryView, error) {
	f.entries.list = list
	if err := body(&f.entries.req); err != nil {
		return admin.EntryView{}, err
	}
	return f.entries.entry, f.readErr
}

func (f *fakeCore) DeleteEntry(_ context.Context, _ admin.Caller, list admin.EntryList, id string,
	ifMatch []string) error {
	f.entries.list, f.entries.id, f.entries.ifMatch = list, id, ifMatch
	return f.readErr
}

func entryCore() *fakeCore {
	e := admin.EntryView{ID: "7", Type: "npm", Package: "axios", Version: "1.14.1", Reason: "incident 7",
		Source: "database", InForce: true, CreatedBy: "token:1111222233334444",
		CreatedAt: time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC), ETag: `"0123456789abcdef0123456789abcdef"`}
	file := admin.EntryView{ID: "fabc", Mirror: "npm-main", Package: "evil-*", Reason: "typosquats", Source: "file",
		ETag: `"00000000000000000000000000000000"`}
	return &fakeCore{entries: entryFake{entry: e, page: admin.EntryPage{Items: []admin.EntryView{file, e},
		Next: "next"}}}
}

const entryJSON = `{"id":"7","type":"npm","package":"axios","version":"1.14.1","reason":"incident 7",` +
	`"source":"database","in_force":true,"created_by":"token:1111222233334444","created_at":"2026-12-21T09:00:00Z",` +
	`"etag":"\"0123456789abcdef0123456789abcdef\""}`

// answerOf sums up an answer: status, Location, ETag, and body.
func answerOf(w *httptest.ResponseRecorder) string {
	return fmt.Sprintf("%d %s %s %s", w.Code, w.Header().Get("Location"), w.Header().Get("ETag"),
		strings.TrimSpace(w.Body.String()))
}

func TestEntryRoutes(t *testing.T) {
	const etag = `"0123456789abcdef0123456789abcdef"`
	for _, c := range []struct {
		base string
		list admin.EntryList
	}{{"/api/v1/deny-entries", admin.DenyList}, {"/api/v1/allow-entries", admin.AllowList}} {
		f := entryCore()
		h := Handler(Routes(f, Options{}), nil)
		list := `{"items":[{"id":"fabc","mirror":"npm-main","package":"evil-*","reason":"typosquats",` +
			`"source":"file","in_force":false,"etag":"\"00000000000000000000000000000000\""},` + entryJSON + `],"next_cursor":"next"}`
		for _, step := range []struct {
			w    *httptest.ResponseRecorder
			want string
		}{
			{serve(h, "GET", c.base+"?type=npm"), "200   " + list},
			{serve(h, "GET", c.base+"/7"), "200  " + etag + " " + entryJSON},
			{post(h, c.base, "application/json", `{"type":"npm","mirror":"m","package":"axios","version":"1.14.1",`+
				`"reason":"incident 7"}`), "201 " + c.base + "/7 " + etag + " " + entryJSON},
			{serve(h, "DELETE", c.base+"/7", "If-Match", `"x"`), "204   "},
		} {
			if got := answerOf(step.w); got != step.want {
				t.Errorf("%s:\n%s\nwant\n%s", c.base, got, step.want)
			}
		}
		want := entryFake{entry: f.entries.entry, page: f.entries.page, list: c.list, id: "7",
			ifMatch: []string{`"x"`}, req: admin.EntryRequest{Type: "npm", Mirror: "m", Package: "axios",
				Version: "1.14.1", Reason: "incident 7"}}
		if !reflect.DeepEqual(f.entries, want) {
			t.Errorf("%s: the core got %+v", c.base, f.entries)
		}
	}
}

func TestEntryRoutesFail(t *testing.T) {
	f := entryCore()
	f.readErr = admin.NewProblem(admin.ProblemSetInFile, "d")
	h := Handler(Routes(f, Options{}), nil)
	for _, r := range []*httptest.ResponseRecorder{
		serve(h, "GET", "/api/v1/deny-entries"),
		serve(h, "GET", "/api/v1/allow-entries/7"),
		post(h, "/api/v1/deny-entries", "application/json", `{"package":"a"}`),
		serve(h, "DELETE", "/api/v1/allow-entries/7"),
	} {
		if p := decodeProblem(t, r); r.Code != http.StatusConflict || p.Code != "set-in-file" {
			t.Errorf("%d %+v", r.Code, p)
		}
	}
	if p := decodeProblem(t, post(h, "/api/v1/deny-entries", "application/json", `{"package":null}`)); p.Code !=
		"invalid-request" || len(p.Errors) != 1 || p.Errors[0].Pointer != "/package" {
		t.Errorf("a refused body: %+v", p)
	}
}
