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

// The answers of a login. They are the same for a wrong name, a wrong password, and a disabled password, so the
// answer does not tell which accounts exist (docs/screens/login.md).
const (
	msgLoginFailed  = "login failed: wrong user name or password"
	msgNoAdminRole  = "login failed: this account has no admin role; use the user web UI"
	msgUnknownRole  = "login failed: the role of this account is unknown to this version of mirror; ask an admin"
	msgLoginLocked  = "too many failed logins from this address; retry later"
	msgLoginUnavail = "mirror cannot check the login now; retry later"
)

// Login is the handler of POST /login: the form fields name and password log in a local account, and the field
// secret alone logs in the break-glass admin. A request locked out by the failed credentials of its address gets
// 429 without a check. A wrong login gets 401, and from the 5th failure in a row of the name 429 with the wait in
// Retry-After; both count toward the lockout of the address. On success the session cookie of the port is set and
// the browser goes to / with 303 See Other. The form is read from the body only, never from the query.
func (w *Web) Login() http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			rw.Header().Set("Allow", http.MethodPost)
			plain(rw, http.StatusMethodNotAllowed, "log in with POST")
			return
		}
		if refuseToken(rw, r) {
			return
		}
		from := w.origin(r)
		if !from.Address.IsValid() {
			// The audit log and the lockout name a login by its address; the server always sets one.
			w.log.Error("a login came without a client address", "port", string(w.port))
			plain(rw, http.StatusInternalServerError, msgLoginUnavail)
			return
		}
		if wait := w.api.lock.locked(from.Address, w.api.now()); wait > 0 {
			rw.Header().Set("Retry-After", strconv.Itoa(wait))
			plain(rw, http.StatusTooManyRequests, msgLoginLocked)
			return
		}
		r.Body = http.MaxBytesReader(rw, r.Body, maxLoginForm)
		if err := r.ParseForm(); err != nil {
			plain(rw, http.StatusBadRequest, "the login form cannot be read")
			return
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
			w.loginFailed(rw, from, err)
			return
		}
		w.setCookie(rw, id)
		toHome(rw, r)
	})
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

// loginFailed answers a login that failed with err.
func (w *Web) loginFailed(rw http.ResponseWriter, from auth.Origin, err error) {
	var wait *auth.WaitError
	switch {
	case errors.Is(err, auth.ErrUnavailable):
		w.log.Error("the login check failed", "port", string(w.port), "cause", authFailure(err))
		plain(rw, http.StatusServiceUnavailable, msgLoginUnavail)
	case errors.As(err, &wait):
		w.api.lock.fail(from.Address, w.api.now())
		retryAfter(rw, wait.Wait)
		plain(rw, http.StatusTooManyRequests, wait.Error())
	case errors.Is(err, auth.ErrUnauthenticated):
		w.api.lock.fail(from.Address, w.api.now())
		plain(rw, http.StatusUnauthorized, msgLoginFailed)
	case errors.Is(err, auth.ErrNoAdminRole):
		plain(rw, http.StatusForbidden, msgNoAdminRole)
	case errors.Is(err, auth.ErrForbidden):
		plain(rw, http.StatusForbidden, msgUnknownRole)
	default:
		w.log.Error("the login failed", "port", string(w.port), "cause", authFailure(err))
		plain(rw, http.StatusInternalServerError, msgLoginUnavail)
	}
}

// toHome sends the browser to the start page of the web UI after a login.
func toHome(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Cache-Control", "no-store")
	http.Redirect(rw, r, "/", http.StatusSeeOther)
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
