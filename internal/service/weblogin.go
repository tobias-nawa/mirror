// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/auth"
)

// LoginCode says how a login ended. The web UIs map each code to a line of the login page; Login writes it as a
// fixed text.
type LoginCode string

// The codes of a login.
const (
	LoginOK             LoginCode = "ok"
	LoginWrong          LoginCode = "wrong"
	LoginWait           LoginCode = "wait"
	LoginNoAdminRole    LoginCode = "no-admin-role"
	LoginUnknownRole    LoginCode = "unknown-role"
	LoginAddressLocked  LoginCode = "address-locked"
	LoginUnavailable    LoginCode = "unavailable"
	LoginFormUnreadable LoginCode = "form-unreadable"
	LoginToken          LoginCode = "token"
	// The codes of the OIDC login: the browser goes to the provider, the port offers no OIDC login, and the
	// refusals of docs/screens/login.md.
	LoginRedirect     LoginCode = "redirect"
	LoginOIDCOff      LoginCode = "oidc-off"
	LoginOIDCOnly     LoginCode = "oidc-only"
	LoginOIDCNoAnswer LoginCode = "oidc-no-answer"
	LoginOIDCNoRole   LoginCode = "oidc-no-role"
	LoginOIDCExpired  LoginCode = "oidc-expired"
	LoginOIDCRefused  LoginCode = "oidc-refused"
)

// LoginCodes returns every code of a login.
func LoginCodes() []LoginCode {
	return []LoginCode{LoginOK, LoginWrong, LoginWait, LoginNoAdminRole, LoginUnknownRole, LoginAddressLocked,
		LoginUnavailable, LoginFormUnreadable, LoginToken, LoginRedirect, LoginOIDCOff, LoginOIDCOnly,
		LoginOIDCNoAnswer, LoginOIDCNoRole, LoginOIDCExpired, LoginOIDCRefused}
}

// LoginResult is how one login ended.
type LoginResult struct {
	Code LoginCode
	// Status is the HTTP status of the answer: 303 for LoginOK.
	Status int
	// Failures and Wait are set for LoginWait: the failures in a row of the account, and the time until its next
	// try.
	Failures int
	Wait     time.Duration
	// Next is the local path that the browser goes to after a login, from the form field next; "/" without one.
	Next string
	// Location is the address of the provider that the browser goes to for LoginRedirect.
	Location string
}

// loginTexts are the fixed texts of Login. They are the same for a wrong name, a wrong password, and a disabled
// password, so the answer does not tell which accounts exist (docs/screens/login.md).
var loginTexts = map[LoginCode]string{
	LoginWrong:          "login failed: wrong user name or password",
	LoginNoAdminRole:    "login failed: this account has no admin role; use the user web UI",
	LoginUnknownRole:    "login failed: the role of this account is unknown to this version of mirror; ask an admin",
	LoginAddressLocked:  "too many failed logins from this address; retry later",
	LoginUnavailable:    "mirror cannot check the login now; retry later",
	LoginFormUnreadable: "the login form cannot be read",
	LoginToken:          msgWebToken,
	LoginOIDCOff:        "this port offers no OIDC login",
	LoginOIDCOnly:       "OIDC login is off: it would be the only way in; create the break-glass admin on the host",
	LoginOIDCNoAnswer:   "OIDC login failed: the provider did not answer. Try again, or use the break-glass admin.",
	LoginOIDCNoRole:     "OIDC login failed: no role for this account; ask an admin to map one of your groups.",
	LoginOIDCExpired:    "OIDC login failed: the login expired or was used; start it again",
	LoginOIDCRefused:    "OIDC login failed: the answer of the provider failed a check",
}

// msgWebToken refuses an API token on a web UI route.
const msgWebToken = "the web UI takes no API token; send it to the API under /api/v1"

// Login is the handler of POST /login for a client without the pages of a web UI: it runs TryLogin and writes the
// result as a fixed text, or sends the browser to the next page with 303 See Other.
func (w *Web) Login() http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			rw.Header().Set("Allow", http.MethodPost)
			plain(rw, http.StatusMethodNotAllowed, "log in with POST")
			return
		}
		res := w.TryLogin(rw, r)
		switch res.Code {
		case LoginOK:
			rw.Header().Set("Cache-Control", "no-store")
			http.Redirect(rw, r, res.Next, http.StatusSeeOther)
		case LoginWait:
			plain(rw, res.Status, (&auth.WaitError{Failures: res.Failures, Wait: res.Wait}).Error())
		default:
			plain(rw, res.Status, loginTexts[res.Code])
		}
	})
}

// TryLogin runs the login of the form of r and writes no body: the form fields name and password log in a local
// account, and the field secret alone logs in the break-glass admin. A request with an Authorization header is
// refused. A request locked out by the failed credentials of its address gets LoginAddressLocked without a check. A
// wrong login gets LoginWrong, and from the 5th failure in a row of the name LoginWait; both count toward the
// lockout of the address, and Retry-After carries a wait. On success the session cookie of the port is set. The form
// is read from the body only, never from the query.
func (w *Web) TryLogin(rw http.ResponseWriter, r *http.Request) LoginResult {
	if r.Header.Get("Authorization") != "" {
		return LoginResult{Code: LoginToken, Status: http.StatusUnauthorized}
	}
	from := w.origin(r)
	if !from.Address.IsValid() {
		// The audit log and the lockout name a login by its address; the server always sets one.
		w.log.Error("a login came without a client address", "port", string(w.port))
		return LoginResult{Code: LoginUnavailable, Status: http.StatusInternalServerError}
	}
	if wait := w.api.lock.locked(from.Address, w.api.now()); wait > 0 {
		rw.Header().Set("Retry-After", strconv.Itoa(wait))
		return LoginResult{Code: LoginAddressLocked, Status: http.StatusTooManyRequests}
	}
	r.Body = http.MaxBytesReader(rw, r.Body, maxLoginForm)
	if err := r.ParseForm(); err != nil {
		return LoginResult{Code: LoginFormUnreadable, Status: http.StatusBadRequest}
	}
	name, password := r.PostForm.Get("name"), r.PostForm.Get("password")
	if secret := r.PostForm.Get("secret"); secret != "" {
		name, password = auth.BreakGlassName, secret
	}
	// The session of the cookie that the browser sent ends with the login (OWASP session management).
	replaces, _ := w.sessionID(r)
	_, id, err := w.m.LoginWith(r.Context(), from, auth.LoginRequest{Name: name, Password: password,
		Replaces: replaces})
	if strings.EqualFold(name, auth.BreakGlassName) {
		w.breakGlassAlert(r.Context(), err)
	}
	if err != nil {
		return w.loginFailed(rw, from, err)
	}
	w.setCookie(rw, id)
	next, ok := LocalPath(r.PostForm.Get("next"))
	if !ok {
		next = "/"
	}
	return LoginResult{Code: LoginOK, Status: http.StatusSeeOther, Next: next}
}

// codeBreakGlassLogin is the alert of every try as the break-glass admin, failed or not
// (docs/concepts/12-alerts-and-metrics.md): a use that nobody planned is seen at once.
const codeBreakGlassLogin = "break-glass-login"

// alertEvery is the shortest time between two log lines of the alert break-glass-login: a flood of tries makes one
// line a minute with their count, not one line each.
const alertEvery = time.Minute

// breakGlassAlert writes the log line of the alert of a try as the break-glass admin that ended with err. The alert
// is critical, so it logs at error. The audit log entry of the try names the client address. On the admin port the
// stored alert comes with that entry (AuthAuditWithAlerts). On another port the break-glass admin does not exist,
// so the entry names no account, and the alert is raised here without it; the tries of a port fold into one alert.
func (w *Web) breakGlassAlert(ctx context.Context, err error) {
	if w.port != auth.AdminPort && w.api != nil && w.api.alerts != nil {
		// A failed write is held in memory and logged by the alert state; the try was refused either way.
		_ = w.api.alerts.Raise(context.WithoutCancel(ctx), alerts.Event{Kind: codeBreakGlassLogin,
			Subject: alerts.Subject{Port: string(w.port)}})
	}
	w.alert.add(err != nil, func(tries, failed int) {
		w.log.Error("alert: logins as the break-glass admin", "alert", codeBreakGlassLogin, "port", string(w.port),
			"tries", tries, "failed", failed)
	})
}

// alertLimit writes the line of an alert at most once in every period: the first try at once, and the tries of the
// rest of the period in one line at its end.
type alertLimit struct {
	mu      sync.Mutex
	every   time.Duration
	last    time.Time
	tries   int
	failed  int
	pending bool
}

func newAlertLimit(every time.Duration) *alertLimit { return &alertLimit{every: every} }

// add counts one try, failed or not, and writes the line with write at once, or at the end of the period.
func (l *alertLimit) add(failed bool, write func(tries, failed int)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.tries++
	if failed {
		l.failed++
	}
	if wait := l.every - time.Since(l.last); wait > 0 {
		if !l.pending {
			l.pending = true
			time.AfterFunc(wait, func() { l.flush(write) })
		}
		return
	}
	l.writeLocked(write)
}

// flush writes the line of the tries counted since the last one.
func (l *alertLimit) flush(write func(tries, failed int)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pending = false
	if l.tries > 0 {
		l.writeLocked(write)
	}
}

func (l *alertLimit) writeLocked(write func(tries, failed int)) {
	write(l.tries, l.failed)
	l.last, l.tries, l.failed = time.Now(), 0, 0
}

// loginFailed returns the result of a login that failed with err.
func (w *Web) loginFailed(rw http.ResponseWriter, from auth.Origin, err error) LoginResult {
	var wait *auth.WaitError
	switch {
	case errors.Is(err, auth.ErrUnavailable):
		w.log.Error("the login check failed", "port", string(w.port), "cause", authFailure(err))
		return LoginResult{Code: LoginUnavailable, Status: http.StatusServiceUnavailable}
	case errors.As(err, &wait):
		w.api.lock.fail(from.Address, w.api.now())
		retryAfter(rw, wait.Wait)
		return LoginResult{Code: LoginWait, Status: http.StatusTooManyRequests, Failures: wait.Failures,
			Wait: wait.Wait}
	case errors.Is(err, auth.ErrUnauthenticated):
		w.api.lock.fail(from.Address, w.api.now())
		return LoginResult{Code: LoginWrong, Status: http.StatusUnauthorized}
	case errors.Is(err, auth.ErrNoAdminRole):
		return LoginResult{Code: LoginNoAdminRole, Status: http.StatusForbidden}
	case errors.Is(err, auth.ErrForbidden):
		return LoginResult{Code: LoginUnknownRole, Status: http.StatusForbidden}
	}
	w.log.Error("the login failed", "port", string(w.port), "cause", authFailure(err))
	return LoginResult{Code: LoginUnavailable, Status: http.StatusInternalServerError}
}

// Logout is the handler of POST /logout: it ends the session of the cookie of the port on the server, with its
// audit log entry, clears the cookie, and sends the browser to the login page. A request without a valid session
// changes nothing and gets the same answer. A session at the OIDC provider stays.
func (w *Web) Logout() http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			rw.Header().Set("Allow", http.MethodPost)
			plain(rw, http.StatusMethodNotAllowed, "log out with POST")
			return
		}
		if refuseToken(rw, r) {
			return
		}
		if raw, ok := w.sessionID(r); ok {
			err := w.m.Logout(r.Context(), w.origin(r), raw)
			if err != nil && !errors.Is(err, auth.ErrUnauthenticated) {
				w.log.Error("the logout failed", "port", string(w.port), "cause", authFailure(err))
				plain(rw, http.StatusServiceUnavailable, "mirror cannot end the session now; retry later")
				return
			}
		}
		w.clearCookie(rw)
		toLogin(rw, r, "")
	})
}

// Protect wraps every route of a web port, the API included, in the protection against requests from another
// origin (docs/concepts/05-roles-and-auth.md, "Sessions"): http.CrossOriginProtection without trusted origins or
// bypass patterns refuses a request that is not GET, HEAD, or OPTIONS from another origin, the other port of the
// host included, and a request of such a method that carries a session cookie of mirror and neither Sec-Fetch-Site
// nor Origin is refused as well; a Cookie header that cannot be read counts as one. deny answers a refused request;
// nil answers 403 with a fixed text. Protect sets no CORS header.
func Protect(next, deny http.Handler) http.Handler {
	if deny == nil {
		deny = http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			plain(rw, http.StatusForbidden, "cross-origin request refused")
		})
	}
	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(deny)
	checked := cop.Handler(next)
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if !safeMethod(r.Method) && r.Header.Get("Sec-Fetch-Site") == "" && r.Header.Get("Origin") == "" &&
			mayHoldSession(r.Header.Values("Cookie")) {
			deny.ServeHTTP(rw, r)
			return
		}
		checked.ServeHTTP(rw, r)
	})
}

// safeMethod reports the methods that http.CrossOriginProtection always lets through and that change nothing.
func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// The paths of the OIDC login of both web UIs: the button posts to the start, and the provider sends the browser
// back to the callback (docs/screens/login.md).
const (
	OIDCStartPath    = "/login/oidc"
	OIDCCallbackPath = "/login/oidc/callback"
)

// oidcSuffix ends the name of the login cookie of an OIDC login. It holds no session, only the key of the open
// login on the server.
const oidcSuffix = "_oidc"

// oidcCookieAge is the lifetime of the login cookie, the 10 minutes of an open login.
const oidcCookieAge = 600

// StartOIDC starts an OIDC login from the form of r and writes no body. It refuses a request with an Authorization
// header, a port without the OIDC login, an address locked out by its failed logins, and a start while OIDC would
// be the only way in (auth.Manager.CheckOIDCOnly). On success it sets the login cookie and returns LoginRedirect
// with the address of the provider.
func (w *Web) StartOIDC(rw http.ResponseWriter, r *http.Request) LoginResult {
	from, res, ok := w.oidcGate(rw, r)
	if !ok {
		return res
	}
	// No OIDC login before the setup: the first admin comes from the setup, not from a role map.
	if done, err := w.SetupDone(r.Context()); err != nil || !done {
		return LoginResult{Code: LoginOIDCOff, Status: http.StatusNotFound}
	}
	r.Body = http.MaxBytesReader(rw, r.Body, maxLoginForm)
	if err := r.ParseForm(); err != nil {
		return LoginResult{Code: LoginFormUnreadable, Status: http.StatusBadRequest}
	}
	if err := w.m.CheckOIDCOnly(r.Context(), w.api.settings.Load().Auth.LocalAccounts); err != nil {
		w.log.Error("the OIDC login is off: it would be the only way in, and no break-glass admin exists",
			"port", string(w.port))
		return LoginResult{Code: LoginOIDCOnly, Status: http.StatusServiceUnavailable}
	}
	next, _ := LocalPath(r.PostForm.Get("next"))
	cookie, location, err := w.oidc.Start(r.Context(), from, w.callback, next)
	switch {
	case errors.Is(err, auth.ErrOIDCProviderDown):
		w.log.Error("the OIDC provider did not answer", "port", string(w.port))
		return w.oidcFailed(r.Context(), from, LoginOIDCNoAnswer, http.StatusServiceUnavailable)
	case errors.Is(err, auth.ErrTooManyLogins):
		retryAfter(rw, time.Minute)
		return LoginResult{Code: LoginUnavailable, Status: http.StatusServiceUnavailable}
	case err != nil:
		w.log.Error("the OIDC login cannot start", "port", string(w.port))
		return LoginResult{Code: LoginUnavailable, Status: http.StatusInternalServerError}
	}
	// SameSite=Lax: the callback is a navigation from the provider, which a Strict cookie would not reach
	// (docs/concepts/05-roles-and-auth.md, "Sessions").
	http.SetCookie(rw, &http.Cookie{Name: w.oidcCookie, Value: cookie.Reveal(), Path: "/", MaxAge: oidcCookieAge,
		Secure: !w.plain, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	return LoginResult{Code: LoginRedirect, Status: http.StatusOK, Location: location}
}

// FinishOIDC ends the OIDC login of the login cookie of r at the callback and writes no body: it checks the answer
// of the provider, finds or creates the user, and sets the session cookie. The login cookie is cleared whatever
// the result. The callback is a GET that any page can send, so one without an open login gets a fixed answer and
// counts nothing; only an answer to an open login that fails a check counts toward the lockout of the address and
// writes login.fail. An entry never names what the provider or the browser sent. The old session of the browser is
// not ended here: its SameSite=Strict cookie does not come with the way back from the provider, and the limits of
// the sessions end it.
func (w *Web) FinishOIDC(rw http.ResponseWriter, r *http.Request) LoginResult {
	from, res, ok := w.oidcGate(rw, r)
	if !ok {
		return res
	}
	raw, _ := cookieValue(r.Header.Values("Cookie"), w.oidcCookie)
	http.SetCookie(rw, &http.Cookie{Name: w.oidcCookie, Value: "", Path: "/", MaxAge: -1, Secure: !w.plain,
		HttpOnly: true, SameSite: http.SameSiteLaxMode})
	if raw == "" {
		return LoginResult{Code: LoginOIDCExpired, Status: http.StatusUnauthorized}
	}
	id, err := w.oidc.Callback(r.Context(), w.port, raw, w.callback, r.URL.RawQuery)
	if err != nil {
		return w.oidcRefused(rw, r.Context(), from, err)
	}
	_, sid, err := w.m.LoginOIDC(r.Context(), from, id)
	switch {
	case errors.Is(err, auth.ErrUnavailable):
		w.log.Error("the OIDC login failed", "port", string(w.port), "cause", authFailure(err))
		return LoginResult{Code: LoginUnavailable, Status: http.StatusServiceUnavailable}
	case errors.Is(err, auth.ErrNoRole):
		return LoginResult{Code: LoginOIDCNoRole, Status: http.StatusForbidden}
	case errors.Is(err, auth.ErrNoAdminRole):
		return LoginResult{Code: LoginNoAdminRole, Status: http.StatusForbidden}
	case errors.Is(err, auth.ErrUnauthenticated):
		w.api.lock.fail(from.Address, w.api.now())
		return LoginResult{Code: LoginOIDCRefused, Status: http.StatusUnauthorized}
	case err != nil:
		w.log.Error("the OIDC login failed", "port", string(w.port), "cause", authFailure(err))
		return LoginResult{Code: LoginUnavailable, Status: http.StatusServiceUnavailable}
	}
	w.setCookie(rw, sid)
	next := id.Next
	if next == "" {
		next = "/"
	}
	return LoginResult{Code: LoginOK, Status: http.StatusSeeOther, Next: next}
}

// oidcGate applies the checks that both steps of an OIDC login share.
func (w *Web) oidcGate(rw http.ResponseWriter, r *http.Request) (auth.Origin, LoginResult, bool) {
	if r.Header.Get("Authorization") != "" {
		return auth.Origin{}, LoginResult{Code: LoginToken, Status: http.StatusUnauthorized}, false
	}
	if w.oidc == nil {
		return auth.Origin{}, LoginResult{Code: LoginOIDCOff, Status: http.StatusNotFound}, false
	}
	from := w.origin(r)
	if !from.Address.IsValid() {
		w.log.Error("a login came without a client address", "port", string(w.port))
		return auth.Origin{}, LoginResult{Code: LoginUnavailable, Status: http.StatusInternalServerError}, false
	}
	if wait := w.api.lock.locked(from.Address, w.api.now()); wait > 0 {
		rw.Header().Set("Retry-After", strconv.Itoa(wait))
		return auth.Origin{}, LoginResult{Code: LoginAddressLocked, Status: http.StatusTooManyRequests}, false
	}
	return from, LoginResult{}, true
}

// oidcRefused maps the refusal of a callback to its code. A callback without an open login counts nothing, as
// FinishOIDC says. An answer to an open login that fails a check counts toward the lockout of the address. The log
// names the stage, never the error text: it can hold what the provider sent.
func (w *Web) oidcRefused(rw http.ResponseWriter, ctx context.Context, from auth.Origin, err error) LoginResult {
	switch {
	case errors.Is(err, auth.ErrOIDCLogin):
		return LoginResult{Code: LoginOIDCExpired, Status: http.StatusUnauthorized}
	case errors.Is(err, auth.ErrOIDCProviderDown):
		w.log.Error("the OIDC provider did not answer", "port", string(w.port))
		return w.oidcFailed(ctx, from, LoginOIDCNoAnswer, http.StatusServiceUnavailable)
	}
	w.api.lock.fail(from.Address, w.api.now())
	w.log.Warn("an OIDC login was refused", "port", string(w.port), "stage", auth.OIDCStage(err))
	if wait := w.api.lock.locked(from.Address, w.api.now()); wait > 0 {
		rw.Header().Set("Retry-After", strconv.Itoa(wait))
	}
	return w.oidcFailed(ctx, from, LoginOIDCRefused, http.StatusUnauthorized)
}

// oidcFailed writes the login.fail entry of a refused OIDC login and returns its result. An entry that cannot be
// written makes the answer "unavailable", as every write without its entry fails (decision 0027).
func (w *Web) oidcFailed(ctx context.Context, from auth.Origin, code LoginCode, status int) LoginResult {
	if err := w.m.RecordOIDCFail(ctx, from, string(code)); err != nil {
		w.log.Error("the audit log entry of a refused OIDC login was not written", "port", string(w.port))
		return LoginResult{Code: LoginUnavailable, Status: http.StatusServiceUnavailable}
	}
	return LoginResult{Code: code, Status: status}
}
