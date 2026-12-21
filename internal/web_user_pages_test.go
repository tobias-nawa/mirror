// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/auth"
)

// post sends a form of the page of the same origin with the session cookie.
func post(h http.Handler, target, cookie string, form url.Values) *httptest.ResponseRecorder {
	return webSend(h, http.MethodPost, target, form, "Cookie", cookie, "Sec-Fetch-Site", "same-origin")
}

// get sends a GET with the session cookie.
func get(h http.Handler, target, cookie string) *httptest.ResponseRecorder {
	return webSend(h, http.MethodGet, target, nil, "Cookie", cookie)
}

// want fails when the answer has another status or lacks one of the texts.
func want(t *testing.T, name string, w *httptest.ResponseRecorder, status int, texts ...string) {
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
	checkCSP(t, name, w)
}

// settle sets the password of name again as the user, so that the user no longer has to change the password that the
// operator set, as after the first login.
func (e *webEnv) settle(t *testing.T, name string) {
	t.Helper()
	ctx := context.Background()
	users, err := e.st.Users(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range users {
		if u.Name == name {
			by := auth.PersonActor(auth.Person{ID: u.ID, Name: u.Name, Role: auth.Role(u.Role)}).From(auth.Origin{
				Port: auth.UserPort, Address: netip.MustParseAddr("192.0.2.1")})
			if err := e.accounts.ChangePassword(ctx, by, webPassword, webPassword+"!"); err != nil {
				t.Fatal(err)
			}
			if err := e.accounts.ChangePassword(ctx, by, webPassword+"!", webPassword); err != nil {
				t.Fatal(err)
			}
			return
		}
	}
	t.Fatalf("no user %s", name)
}

var tokenValue = regexp.MustCompile(`<code class="secret">([^<]+)</code>`)

func TestWebUserTokens(t *testing.T) {
	t.Parallel()
	e := newWebEnv(t, true)
	e.settle(t, "dev")
	cookie := e.login(t, e.user, "dev", "__Host-mirror_user")
	want(t, "the empty list", get(e.user, "/tokens", cookie), http.StatusOK, "My tokens <bdi>0</bdi>",
		`href="/tokens/new"`)
	want(t, "the form", get(e.user, "/tokens/new", cookie), http.StatusOK, `value="pull" checked`,
		`value="npm-main"`, `value="exemptions.request"`, `name="days" value="90"`, "at most <bdi>365</bdi>")
	if w := get(e.user, "/tokens/new", cookie); strings.Contains(w.Body.String(), `value="audit.read"`) {
		t.Errorf("the user port offers a scope of the admin port:\n%s", w.Body)
	}
	w := post(e.user, "/tokens", cookie, url.Values{"name": {"laptop"}, "kind": {"pull"}, "mirrors": {"named"},
		"mirror": {"npm-main"}, "days": {"30"}})
	want(t, "a new token", w, http.StatusOK, "shown once", "pull npm-main")
	m := tokenValue.FindStringSubmatch(w.Body.String())
	if m == nil || !strings.HasPrefix(m[1], "mirror_pull_") {
		t.Fatalf("the value of the new token is not shown:\n%s", w.Body)
	}
	list := get(e.user, "/tokens", cookie)
	want(t, "the list", list, http.StatusOK, "My tokens <bdi>1</bdi>", "<bdi>laptop</bdi>", ">active<")
	if strings.Contains(list.Body.String(), m[1]) {
		t.Error("the list shows the value of a token")
	}
	id := regexp.MustCompile(`action="/tokens/([^/]+)/rotate"`).FindStringSubmatch(list.Body.String())
	if id == nil {
		t.Fatalf("the active token has no Rotate:\n%s", list.Body)
	}
	want(t, "a rotation", post(e.user, "/tokens/"+id[1]+"/rotate", cookie, nil), http.StatusOK, "shown once",
		"Old token")
	want(t, "the list after the rotation", get(e.user, "/tokens", cookie), http.StatusOK, ">rotated<",
		"works until")
	want(t, "the confirmation", get(e.user, "/tokens/"+id[1]+"/revoke", cookie), http.StatusOK,
		"refused from the next request", `action="/tokens/`+id[1]+`/revoke"`)
	if w := post(e.user, "/tokens/"+id[1]+"/revoke", cookie, nil); w.Code != http.StatusSeeOther ||
		w.Header().Get("Location") != "/tokens" {
		t.Errorf("revoke: %d %v", w.Code, w.Header())
	}
	want(t, "the list after the revocation", get(e.user, "/tokens", cookie), http.StatusOK, ">revoked<")
	want(t, "a revoked token", get(e.user, "/tokens/"+id[1]+"/revoke", cookie), http.StatusNotFound,
		"no such token")
}

func TestWebUserTokenRefusals(t *testing.T) {
	t.Parallel()
	e := newWebEnv(t, true)
	e.settle(t, "dev")
	cookie := e.login(t, e.user, "dev", "__Host-mirror_user")
	tests := []struct {
		name   string
		form   url.Values
		status int
		text   string
	}{
		{"a lifetime over the most", url.Values{"name": {"x"}, "kind": {"pull"}, "days": {"400"}},
			http.StatusBadRequest, "not created: expires: at most <bdi>365</bdi> days"},
		{"no number of days", url.Values{"name": {"x"}, "kind": {"pull"}, "days": {"soon"}},
			http.StatusBadRequest, "a whole number of days"},
		{"a scope of the admin port", url.Values{"name": {"x"}, "kind": {"api"}, "scope": {"audit.read"},
			"days": {"9"}}, http.StatusForbidden, "not created:"},
		{"a mirror that does not exist", url.Values{"name": {"x"}, "kind": {"pull"}, "mirrors": {"named"},
			"mirror": {"<b>gone</b>"}, "days": {"9"}}, http.StatusBadRequest, "&lt;b&gt;gone&lt;/b&gt;"},
	}
	for _, tt := range tests {
		want(t, tt.name, post(e.user, "/tokens", cookie, tt.form), tt.status, tt.text)
	}
	want(t, "the rotation of no token", post(e.user, "/tokens/nothing/rotate", cookie, nil), http.StatusNotFound,
		"not rotated:")
	want(t, "the revocation of no token", post(e.user, "/tokens/nothing/revoke", cookie, nil),
		http.StatusNotFound, "not revoked:")
	if w := webSend(e.user, http.MethodPost, "/tokens", url.Values{"name": {"x"}}, "Cookie", cookie,
		"Sec-Fetch-Site", "cross-site"); w.Code != http.StatusForbidden {
		t.Errorf("a token from another site: %d", w.Code)
	}
	if w := webSend(e.user, http.MethodGet, "/tokens", nil); w.Code != http.StatusSeeOther {
		t.Errorf("the tokens without a session: %d", w.Code)
	}
}

func TestWebReaderPages(t *testing.T) {
	t.Parallel()
	e := newWebEnv(t, true)
	if _, err := e.accounts.CreateUser(context.Background(), operator(), auth.NewUser{Name: "rita",
		Role: auth.Reader, Password: webPassword}); err != nil {
		t.Fatal(err)
	}
	cookie := e.login(t, e.user, "rita", "__Host-mirror_user")
	w := get(e.user, "/tokens/new", cookie)
	want(t, "the form of a reader", w, http.StatusOK, `value="packages.read"`)
	if strings.Contains(w.Body.String(), `value="pull"`) {
		t.Errorf("a reader is offered a pull token:\n%s", w.Body)
	}
	want(t, "the requests of a reader", get(e.user, "/exemptions", cookie), http.StatusForbidden, "cannot read:")
}

func TestWebUserExemptions(t *testing.T) {
	t.Parallel()
	e := newWebEnv(t, true)
	e.settle(t, "dev")
	cookie := e.login(t, e.user, "dev", "__Host-mirror_user")
	want(t, "no request", get(e.user, "/exemptions", cookie), http.StatusOK, "My requests <bdi>0</bdi>")
	want(t, "the form from blocked-page", get(e.user, "/exemptions/ask?mirror=npm-main&package=next&version=16.5.2",
		cookie), http.StatusOK, `value="npm-main" selected`, `value="next"`, `value="16.5.2"`)
	w := post(e.user, "/exemptions", cookie, url.Values{"mirror": {"npm-main"}, "package": {"next"},
		"version": {"16.5.2"}, "reason": {"needed for the <release>"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/exemptions" {
		t.Fatalf("ask: %d %v\n%s", w.Code, w.Header(), w.Body)
	}
	list := get(e.user, "/exemptions", cookie)
	want(t, "the request", list, http.StatusOK, "My requests <bdi>1</bdi>", "cooldown-active", ">open<",
		"needed for the &lt;release&gt;")
	m := regexp.MustCompile(`action="/exemptions/(\d+)/withdraw"><input type="hidden" name="etag" value="([^"]+)"`).
		FindStringSubmatch(list.Body.String())
	if m == nil {
		t.Fatalf("an open request has no Withdraw:\n%s", list.Body)
	}
	want(t, "a stale ETag", post(e.user, "/exemptions/"+m[1]+"/withdraw", cookie,
		url.Values{"etag": {`"0000"`}}), http.StatusPreconditionFailed, "not withdrawn:")
	etag := strings.ReplaceAll(m[2], "&#34;", `"`)
	if w := post(e.user, "/exemptions/"+m[1]+"/withdraw", cookie, url.Values{"etag": {etag}}); w.Code !=
		http.StatusSeeOther {
		t.Errorf("withdraw: %d\n%s", w.Code, w.Body)
	}
	want(t, "the withdrawn request", get(e.user, "/exemptions", cookie), http.StatusOK, ">withdrawn<",
		"by <bdi>dev</bdi>")
	want(t, "a refused request", post(e.user, "/exemptions", cookie, url.Values{"mirror": {"npm-main"},
		"package": {"next"}, "version": {"16.*"}, "reason": {"x"}}), http.StatusBadRequest, "not asked:",
		`value="16.*"`)
}

// TestWebUserPortOtherTokens: an admin logged in on the user port gets only what the user port offers, so the token
// of another owner and a machine token are neither rotated nor revoked there, and both keep working.
func TestWebUserPortOtherTokens(t *testing.T) {
	t.Parallel()
	e := newWebEnv(t, true)
	ctx := context.Background()
	if _, err := e.accounts.CreateUser(ctx, operator(), auth.NewUser{Name: "boss", Role: auth.Admin,
		Password: webPassword}); err != nil {
		t.Fatal(err)
	}
	e.settle(t, "dev")
	e.settle(t, "boss")
	dev := e.login(t, e.user, "dev", "__Host-mirror_user")
	want(t, "the token of dev", post(e.user, "/tokens", dev, url.Values{"name": {"laptop"}, "kind": {"pull"},
		"days": {"30"}}), http.StatusOK, "shown once")
	machine, err := e.accounts.CreateToken(ctx, operator(), auth.TokenRequest{Kind: auth.PullToken, Name: "ci",
		Machine: true})
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := e.st.Tokens(ctx)
	if err != nil || len(tokens) != 2 {
		t.Fatalf("tokens: %+v %v", tokens, err)
	}
	boss := e.login(t, e.user, "boss", "__Host-mirror_user")
	for _, tk := range tokens {
		want(t, "rotate "+tk.Name, post(e.user, "/tokens/"+tk.ID+"/rotate", boss, nil), http.StatusForbidden,
			"not rotated:")
		want(t, "revoke "+tk.Name, post(e.user, "/tokens/"+tk.ID+"/revoke", boss, nil), http.StatusForbidden,
			"not revoked:")
		if got, err := e.st.Token(ctx, tk.ID); err != nil || !got.RevokedAt.IsZero() || got.ReplacedBy != "" {
			t.Errorf("token %s changed: %+v %v", tk.Name, got, err)
		}
	}
	if tokens[0].ID != machine.ID && tokens[1].ID != machine.ID {
		t.Error("the machine token is not among the tokens")
	}
}
