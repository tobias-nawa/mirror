// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package userweb

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/user"
)

// fakeAccount is the core of the token pages with the answers of a test.
type fakeAccount struct {
	noCaller bool
	own      []user.TokenView
	ownErr   error
	err      error
	got      user.TokenRequest
	form     user.MirrorForm
}

func (f *fakeAccount) Caller(context.Context) (user.Caller, bool) { return user.Caller{}, !f.noCaller }

func (f *fakeAccount) MirrorNames() []string { return []string{"npm-main"} }

func (f *fakeAccount) TokenForm(user.Caller, bool) user.TokenForm {
	return user.TokenForm{Pull: true, Scopes: []string{"packages.read"}, Mirrors: f.MirrorNames(),
		Lifetime: 90 * 24 * time.Hour, Max: 365 * 24 * time.Hour}
}

func (f *fakeAccount) OwnTokens(context.Context, user.Caller) ([]user.TokenView, error) {
	return f.own, f.ownErr
}

func (f *fakeAccount) CreateToken(_ context.Context, _ user.Caller, req user.TokenRequest) (user.IssuedToken,
	error) {
	f.got = req
	return user.IssuedToken{ID: "n1", Name: req.Name, Kind: "api", Scopes: req.Scopes}, f.err
}

func (f *fakeAccount) RotateToken(context.Context, user.Caller, string) (user.IssuedToken, error) {
	return user.IssuedToken{ID: "n2", Name: "laptop", Kind: "pull", Mirrors: []string{"npm-main"}}, f.err
}

func (f *fakeAccount) RevokeToken(context.Context, user.Caller, string) error { return f.err }

func (f *fakeAccount) MirrorForm() user.MirrorForm { return f.form }

// fakeExemptions are the operations of the own requests with the answers of a test.
type fakeExemptions struct {
	page    user.RequestPage
	err     error
	asked   user.AskRequest
	ifMatch []string
}

func (f *fakeExemptions) ListMyRequests(context.Context, user.Caller, user.Query) (user.RequestPage, error) {
	return f.page, f.err
}

func (f *fakeExemptions) AskForExemption(_ context.Context, _ user.Caller, body func(*user.AskRequest) error) (
	user.RequestView, error) {
	_ = body(&f.asked)
	return user.RequestView{}, f.err
}

func (f *fakeExemptions) WithdrawMyRequest(_ context.Context, _ user.Caller, _ string, ifMatch []string) (
	user.RequestView, error) {
	f.ifMatch = ifMatch
	return user.RequestView{}, f.err
}

func pages(t *testing.T, acc *fakeAccount, ex *fakeExemptions) http.Handler {
	t.Helper()
	h, err := Handler(Options{Sessions: fakeSessions{state: user.LoginState{SetupDone: true, LocalAccounts: true}},
		Account: acc, Exemptions: ex, Text: catalog(t), Viewer: func(context.Context) (user.Viewer, bool) {
			return user.Viewer{Name: "carol", Role: "developer"}, true
		}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func do(h http.Handler, method, target string, form url.Values) *httptest.ResponseRecorder {
	var r *http.Request
	if method == http.MethodPost {
		r = httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func expect(t *testing.T, name string, w *httptest.ResponseRecorder, status int, texts ...string) {
	t.Helper()
	if w.Code != status {
		t.Errorf("%s: %d, want %d\n%s", name, w.Code, status, w.Body)
		return
	}
	for _, s := range texts {
		if !strings.Contains(w.Body.String(), s) {
			t.Errorf("%s: the page lacks %q\n%s", name, s, w.Body)
		}
	}
}

func TestTokens(t *testing.T) {
	now := time.Now()
	acc := &fakeAccount{own: []user.TokenView{
		{ID: "a", Name: "laptop", Kind: "pull", State: user.TokenActive, Owner: &user.UserRef{Name: "carol"},
			ExpiresAt: now.Add(time.Hour)},
		{ID: "b", Name: "old", Kind: "api", Scopes: []string{"packages.read"}, State: user.TokenRotated,
			GraceUntil: now.Add(time.Hour)},
		{ID: "c", Name: "gone", Kind: "pull", State: user.TokenRevoked},
	}}
	h := pages(t, acc, &fakeExemptions{})
	w := do(h, http.MethodGet, "/tokens", nil)
	expect(t, "the list", w, http.StatusOK, "My tokens <bdi>3</bdi>", `action="/tokens/a/rotate"`,
		`href="/tokens/b/revoke"`, "works until", "packages.read")
	if strings.Contains(w.Body.String(), "/tokens/b/rotate") || strings.Contains(w.Body.String(), "/tokens/c/") {
		t.Errorf("a token that is not active has Rotate, or a revoked one Revoke:\n%s", w.Body)
	}
	w = do(h, http.MethodPost, "/tokens", url.Values{"name": {"ci"}, "kind": {"api"}, "scope": {"packages.read"},
		"mirror": {"npm-main"}, "days": {"7"}})
	expect(t, "a new token", w, http.StatusOK, "shown once")
	if acc.got.Machine || acc.got.Mirrors != nil || acc.got.Lifetime != 7*24*time.Hour {
		t.Errorf("the request: %+v", acc.got)
	}
	expect(t, "a rotation", do(h, http.MethodPost, "/tokens/a/rotate", nil), http.StatusOK, "pull npm-main")
	if w := do(h, http.MethodPost, "/tokens/a/revoke", nil); w.Code != http.StatusSeeOther {
		t.Errorf("revoke: %d", w.Code)
	}
	acc.err = user.NewProblem(user.ProblemInvalidRequest, "the name <x> is taken")
	expect(t, "a refused token", do(h, http.MethodPost, "/tokens", url.Values{"name": {"x"}, "kind": {"pull"},
		"days": {"7"}}), http.StatusBadRequest, "not created: <bdi>the name &lt;x&gt; is taken</bdi>")
	acc.ownErr = acc.err
	expect(t, "a list that cannot be read", do(h, http.MethodGet, "/tokens", nil), http.StatusBadRequest,
		"cannot read:")
}

func TestTokensWithoutCaller(t *testing.T) {
	h := pages(t, &fakeAccount{noCaller: true}, &fakeExemptions{})
	if w := do(h, http.MethodGet, "/tokens", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("the list: %d", w.Code)
	}
	for _, target := range []string{"/tokens", "/tokens/a/rotate", "/tokens/a/revoke", "/exemptions",
		"/exemptions/1/withdraw"} {
		form := url.Values{"name": {"x"}, "kind": {"pull"}, "days": {"9"}}
		if w := do(h, http.MethodPost, target, form); w.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d", target, w.Code)
		}
	}
	if w := do(h, http.MethodGet, "/exemptions", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("the requests: %d", w.Code)
	}
}

func TestExemptions(t *testing.T) {
	ex := &fakeExemptions{page: user.RequestPage{Items: []user.RequestView{
		{ID: "1", Mirror: "npm-main", Package: "<next>", Version: "16.5.2", Reason: "release", State: "open",
			BlockCode: "cooldown-active", CreatedAt: "2026-12-18T11:20:00Z", ETag: `"t1"`},
		{ID: "2", Mirror: "npm-main", Package: "undici", Version: "8.14.1", Reason: "hotfix", State: "rejected",
			DecidedBy: "alice", RejectionReason: "wait"},
	}}}
	h := pages(t, &fakeAccount{}, ex)
	w := do(h, http.MethodGet, "/exemptions", nil)
	expect(t, "the requests", w, http.StatusOK, "My requests <bdi>2</bdi>", "2026-12-18 11:20",
		"<bdi>&lt;next&gt;</bdi>", `action="/exemptions/1/withdraw"`, "by <bdi>alice</bdi>",
		"rejected: &#34;<bdi>wait</bdi>&#34;")
	expect(t, "the form", do(h, http.MethodGet, "/exemptions/ask?mirror=npm-main&package=next", nil),
		http.StatusOK, `value="npm-main" selected`, `value="next"`)
	w = do(h, http.MethodPost, "/exemptions", url.Values{"mirror": {"npm-main"}, "package": {" next "},
		"version": {"16.5.2"}, "reason": {"release"}})
	if w.Code != http.StatusSeeOther || ex.asked.Package != "next" {
		t.Errorf("ask: %d %+v", w.Code, ex.asked)
	}
	if w := do(h, http.MethodPost, "/exemptions/1/withdraw", url.Values{"etag": {`"t1"`}}); w.Code !=
		http.StatusSeeOther || ex.ifMatch[0] != `"t1"` {
		t.Errorf("withdraw: %d %v", w.Code, ex.ifMatch)
	}
	if do(h, http.MethodPost, "/exemptions/1/withdraw", nil); ex.ifMatch != nil {
		t.Errorf("a withdraw without an ETag sends %v", ex.ifMatch)
	}
	ex.err = user.NewProblem(user.ProblemInvalidRequest, "version: one exact version")
	expect(t, "a refused request", do(h, http.MethodPost, "/exemptions", url.Values{"mirror": {"npm-main"},
		"version": {"16.*"}}), http.StatusBadRequest, "not asked:", `value="16.*"`)
	expect(t, "a refused withdraw", do(h, http.MethodPost, "/exemptions/1/withdraw", nil), http.StatusBadRequest,
		"not withdrawn:")
	expect(t, "a list that cannot be read", do(h, http.MethodGet, "/exemptions", nil), http.StatusBadRequest,
		"cannot read:")
}

func TestFormTooLarge(t *testing.T) {
	h := pages(t, &fakeAccount{}, &fakeExemptions{})
	big := url.Values{"reason": {strings.Repeat("x", 70<<10)}}
	for _, target := range []string{"/tokens", "/exemptions", "/exemptions/1/withdraw"} {
		if w := do(h, http.MethodPost, target, big); w.Code != http.StatusBadRequest {
			t.Errorf("a large form to %s: %d", target, w.Code)
		}
	}
	defer func() {
		if recover() == nil {
			t.Error("a fixed query that does not parse does not panic")
		}
	}()
	mustQuery("nothing=1")
}
