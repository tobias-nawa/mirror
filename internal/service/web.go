// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/auth"
)

// The paths of the login page and of the logout of both web UIs (docs/screens/login.md).
const (
	LoginPath  = "/login"
	LogoutPath = "/logout"
)

// maxLoginForm bounds the body of a login: a name of 64 bytes and a password of 128 code points, each encoded as
// up to 12 bytes in a form, fit with room to spare.
const maxLoginForm = 8 << 10

// The cookie names of the two web UIs (docs/concepts/05-roles-and-auth.md, "Sessions"). A port in plain HTTP mode
// uses the names without the prefix, which a browser accepts only from a secure origin.
const (
	userCookie  = "mirror_user"
	adminCookie = "mirror_admin"
	hostPrefix  = "__Host-"
)

// sessionCookies are every name a session cookie of mirror has, on any port and in any mode.
var sessionCookies = []string{hostPrefix + userCookie, hostPrefix + adminCookie, userCookie, adminCookie}

// WebOptions are what the session handlers of one port need.
type WebOptions struct {
	// Port is auth.UserPort or auth.AdminPort.
	Port auth.Port
	// PlainHTTP is <port>.tls = "off". Only then the cookie has no Secure flag and no __Host- prefix; behind a
	// reverse proxy that ends TLS it keeps both.
	PlainHTTP bool
	// Lockout is the table of client addresses whose credential failed. One table serves every port of the node.
	Lockout *Lockout
	Logger  *slog.Logger
}

// Web holds the login, the logout, and the session check of the web UI of one port. The pages of the web UI mount
// its handlers (docs/concepts/06-architecture.md: userweb and adminweb). It is safe for concurrent use.
type Web struct {
	m      *auth.Manager
	port   auth.Port
	plain  bool
	cookie string
	lock   *Lockout
	log    *slog.Logger
	alert  *alertLimit
}

// NewWeb returns the session handlers of the port of opt on the accounts of m.
func NewWeb(m *auth.Manager, opt WebOptions) (*Web, error) {
	var name string
	switch opt.Port {
	case auth.UserPort:
		name = userCookie
	case auth.AdminPort:
		name = adminCookie
	default:
		return nil, fmt.Errorf("service: the %q port has no web UI", opt.Port)
	}
	switch {
	case m == nil:
		return nil, errors.New("service: the accounts are missing")
	case opt.Lockout == nil:
		return nil, errors.New("service: the lockout of client addresses is missing")
	}
	if !opt.PlainHTTP {
		name = hostPrefix + name
	}
	log := opt.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Web{m: m, port: opt.Port, plain: opt.PlainHTTP, cookie: name, lock: opt.Lockout, log: log,
		alert: newAlertLimit(alertEvery)}, nil
}

// CookieName returns the name of the session cookie of the port; the port reads no other name.
func (w *Web) CookieName() string { return w.cookie }

type actorKey struct{}

// SessionActor returns the person that RequireSession checked for the request of ctx.
func SessionActor(ctx context.Context) (auth.Actor, bool) {
	a, ok := ctx.Value(actorKey{}).(auth.Actor)
	return a, ok
}

// HasSessionCookie reports whether r carries a session cookie of mirror under any of its names. An API route
// refuses such a request with session-on-api, and the cross-origin check refuses it without Sec-Fetch-Site and
// Origin.
func HasSessionCookie(r *http.Request) bool {
	for _, n := range sessionCookies {
		if len(r.CookiesNamed(n)) > 0 {
			return true
		}
	}
	return false
}

// origin is where a request came from, for the audit log.
func (w *Web) origin(r *http.Request) auth.Origin {
	return auth.Origin{Port: w.port, Address: clientAddress(r.Context())}
}

// sessionID returns the value of the session cookie of the port when r carries exactly one. Two cookies of one
// name mean that someone else set one, which the __Host- prefix prevents and plain HTTP does not; neither is used.
func (w *Web) sessionID(r *http.Request) (string, bool) {
	return cookieValue(r.Header.Values("Cookie"), w.cookie)
}

// cookieValue returns the value of the cookie name in the Cookie header lines when they hold it exactly once and
// can be read. It splits the lines itself: http.Request.Cookies stops after a fixed number of parts and skips a part
// it cannot parse, so a second cookie of the name could hide behind them. A part without "=" or with an empty name
// makes the lines unreadable, and they then name no session.
func cookieValue(lines []string, name string) (string, bool) {
	var value string
	n := 0
	for _, line := range lines {
		for part := range strings.SplitSeq(line, ";") {
			part = strings.Trim(part, " \t")
			if part == "" {
				continue
			}
			k, v, ok := strings.Cut(part, "=")
			k = strings.Trim(k, " \t")
			if !ok || k == "" {
				return "", false
			}
			if k == name {
				value, n = strings.Trim(v, " \t"), n+1
			}
		}
	}
	if n != 1 {
		return "", false
	}
	return value, true
}

// setCookie sends the session id as the cookie of the port: HttpOnly, SameSite=Strict, Path=/, no Domain, and no
// Max-Age, and Secure unless the port speaks plain HTTP.
func (w *Web) setCookie(rw http.ResponseWriter, id auth.SessionID) {
	http.SetCookie(rw, &http.Cookie{Name: w.cookie, Value: id.Reveal(), Path: "/", Secure: !w.plain, HttpOnly: true,
		SameSite: http.SameSiteStrictMode})
}

// clearCookie deletes the cookie of the port in the browser.
func (w *Web) clearCookie(rw http.ResponseWriter) {
	http.SetCookie(rw, &http.Cookie{Name: w.cookie, Value: "", Path: "/", MaxAge: -1, Secure: !w.plain,
		HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

// RequireSession lets a request through to next only with a valid session of this port, and puts its person in the
// context (SessionActor). A request with an Authorization header is refused: a web UI route takes no API token. A
// request without a session, or with one that is unknown, of the other port, or ended, has its cookie cleared; a GET
// or HEAD goes to the login page of the port, where an ended session names its reason in the query, and every other
// method gets 401, so a form sent after the end never looks like a success.
func (w *Web) RequireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if refuseToken(rw, r) {
			return
		}
		raw, ok := w.sessionID(r)
		if !ok {
			noSession(rw, r, "")
			return
		}
		a, err := w.m.CheckSession(r.Context(), w.origin(r), raw)
		var ended *auth.SessionEndedError
		switch {
		case err == nil:
			next.ServeHTTP(rw, r.WithContext(context.WithValue(r.Context(), actorKey{}, a)))
		case errors.Is(err, auth.ErrUnavailable):
			w.log.Error("the session check failed", "port", string(w.port), "cause", authFailure(err))
			plain(rw, http.StatusServiceUnavailable, "mirror cannot check the session now; retry later")
		case errors.As(err, &ended):
			w.clearCookie(rw)
			noSession(rw, r, string(ended.Reason))
		default:
			w.clearCookie(rw)
			noSession(rw, r, "")
		}
	})
}

// noSession answers a request without a valid session: a GET or HEAD goes to the login page, with the reason of an
// end, and every other method gets 401.
func noSession(rw http.ResponseWriter, r *http.Request, ended string) {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		toLogin(rw, r, ended)
		return
	}
	plain(rw, http.StatusUnauthorized, "no valid session; log in again")
}

// refuseToken answers 401 to a request with an Authorization header and reports whether it did.
func refuseToken(rw http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("Authorization") == "" {
		return false
	}
	plain(rw, http.StatusUnauthorized, "the web UI takes no API token; send it to the API under /api/v1")
	return true
}

// toLogin sends the browser to the login page with 303 See Other, so the next request is a GET.
func toLogin(rw http.ResponseWriter, r *http.Request, ended string) {
	target := LoginPath
	if ended != "" {
		target += "?ended=" + ended
	}
	rw.Header().Set("Cache-Control", "no-store")
	http.Redirect(rw, r, target, http.StatusSeeOther)
}

// plain answers status with a fixed text. The text names nothing that came with the request.
func plain(rw http.ResponseWriter, status int, text string) {
	h := rw.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	rw.WriteHeader(status)
	_, _ = rw.Write([]byte(text + "\n"))
}

// retryAfter sets Retry-After to d in whole seconds, rounded up (RFC 9110, section 10.2.3).
func retryAfter(rw http.ResponseWriter, d time.Duration) {
	s := int64((d + time.Second - 1) / time.Second)
	rw.Header().Set("Retry-After", strconv.FormatInt(max(s, 1), 10))
}
