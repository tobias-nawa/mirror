// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/store"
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

// WebOptions are what the session handlers of one port need.
type WebOptions struct {
	// Port is auth.UserPort or auth.AdminPort.
	Port auth.Port
	// PlainHTTP is <port>.tls = "off". Only then the cookie has no Secure flag and no __Host- prefix; behind a
	// reverse proxy that ends TLS it keeps both.
	PlainHTTP bool
	// API holds the lockout of client addresses whose credential failed: one table of the node serves the API and
	// the logins of both web UIs (docs/concepts/08-api.md, "Limits").
	API    *API
	Logger *slog.Logger
	// OIDC is the OIDC login that both ports share, nil while oidc.issuer is empty. Callback is the callback
	// address of this port, built from its public address; empty means that this port offers no OIDC login.
	OIDC     OIDCLogin
	Callback string
}

// OIDCLogin is the OIDC login of both ports; *auth.OIDC implements it.
type OIDCLogin interface {
	Start(ctx context.Context, from auth.Origin, callback, next string) (auth.OIDCCookie, string, error)
	Callback(ctx context.Context, port auth.Port, cookie, callback, rawQuery string) (auth.OIDCIdentity, error)
}

// Web holds the login, the logout, and the session check of the web UI of one port. The pages of the web UI mount
// its handlers (docs/concepts/06-architecture.md: userweb and adminweb). It is safe for concurrent use.
type Web struct {
	oidc       OIDCLogin
	callback   string
	oidcCookie string
	m          *auth.Manager
	port       auth.Port
	plain      bool
	cookie     string
	api        *API
	log        *slog.Logger
	alert      *alertLimit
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
	case opt.API == nil:
		return nil, errors.New("service: the API with the lockout of client addresses is missing")
	}
	oidcName := name + oidcSuffix
	if !opt.PlainHTTP {
		name, oidcName = hostPrefix+name, hostPrefix+oidcName
	}
	log := opt.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	w := &Web{m: m, port: opt.Port, plain: opt.PlainHTTP, cookie: name, api: opt.API, log: log,
		alert: newAlertLimit(alertEvery), oidcCookie: oidcName}
	if opt.OIDC != nil && opt.Callback != "" {
		w.oidc, w.callback = opt.OIDC, opt.Callback
	}
	return w, nil
}

// CookieName returns the name of the session cookie of the port; the port reads no other name.
func (w *Web) CookieName() string { return w.cookie }

type actorKey struct{}

// SessionActor returns the person that RequireSession checked for the request of ctx.
func SessionActor(ctx context.Context) (auth.Actor, bool) {
	a, ok := ctx.Value(actorKey{}).(auth.Actor)
	return a, ok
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

// cookiePart is one part of a Cookie header line: a name and a value, or a part that cannot be read.
type cookiePart struct {
	name, value string
	ok          bool
}

// cookieParts splits the Cookie header lines into their parts. It splits them itself: http.Request.Cookies stops
// after a fixed number of parts and skips a part it cannot parse, so a second cookie of a name could hide behind
// them. A part without "=" or with an empty name has no name, and ok is false.
func cookieParts(lines []string) []cookiePart {
	var out []cookiePart
	for _, line := range lines {
		for part := range strings.SplitSeq(line, ";") {
			part = strings.Trim(part, " \t")
			if part == "" {
				continue
			}
			k, v, ok := strings.Cut(part, "=")
			k = strings.Trim(k, " \t")
			out = append(out, cookiePart{name: k, value: strings.Trim(v, " \t"), ok: ok && k != ""})
		}
	}
	return out
}

// cookieValue returns the value of the cookie name in the Cookie header lines when they hold it exactly once;
// otherwise the lines name no session. A part without "=" or with an empty name is a cookie without a name
// (RFC 6265bis, section 5.6), which a browser may send for another site of the host; it is skipped.
func cookieValue(lines []string, name string) (string, bool) {
	var value string
	n := 0
	for _, p := range cookieParts(lines) {
		if p.ok && p.name == name {
			value, n = p.value, n+1
		}
	}
	if n != 1 {
		return "", false
	}
	return value, true
}

// mayHoldSession reports whether the Cookie header lines carry a session cookie of mirror under any of its names,
// or a part without a name, which a client might take for one.
func mayHoldSession(lines []string) bool {
	for _, p := range cookieParts(lines) {
		if !p.ok || hasSessionCookie([]string{p.name}) {
			return true
		}
	}
	return false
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
	plain(rw, http.StatusUnauthorized, msgWebToken)
	return true
}

// toLogin sends the browser to the login page with 303 See Other, so the next request is a GET. The path of a GET
// or HEAD goes along as next, so that the browser comes back to it after the login (docs/screens/login.md).
func toLogin(rw http.ResponseWriter, r *http.Request, ended string) {
	q := url.Values{}
	if ended != "" {
		q.Set("ended", ended)
	}
	if p, ok := LocalPath(r.URL.Path); ok && p != "/" && p != LoginPath &&
		(r.Method == http.MethodGet || r.Method == http.MethodHead) {
		q.Set("next", p)
	}
	target := LoginPath
	if len(q) > 0 {
		target += "?" + q.Encode()
	}
	rw.Header().Set("Cache-Control", "no-store")
	http.Redirect(rw, r, target, http.StatusSeeOther)
}

// maxLocalPath bounds a path that a web UI sends the browser back to (docs/concepts/13-languages.md, "A user's
// choice").
const maxLocalPath = 512

// LocalPath reports whether p is a path on the same host and port that a web UI may send the browser to after a
// login or a change of the language: its first byte is "/", its second byte, if any, is neither "/" nor "\", it
// has no "\", no byte below 0x20 and no 0x7F, and at most 512 bytes. A browser reads "//host" and "/\host" as
// another host, so neither passes, and a path that passes can never name another origin.
func LocalPath(p string) (string, bool) {
	if p == "" || len(p) > maxLocalPath || p[0] != '/' {
		return "", false
	}
	if len(p) > 1 && (p[1] == '/' || p[1] == '\\') {
		return "", false
	}
	for i := 0; i < len(p); i++ {
		if c := p[i]; c < 0x20 || c == 0x7F || c == '\\' {
			return "", false
		}
	}
	return p, true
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

// LoginState is what the login page of a port shows besides the form (docs/screens/login.md).
type LoginState struct {
	// SetupDone is false while no user exists.
	SetupDone bool
	// LocalAccounts is auth.local_accounts in force.
	LocalAccounts bool
	// BreakGlass is set on the admin port when the break-glass admin exists; the user port never offers its form.
	BreakGlass bool
	// OIDC is set when the port offers the OIDC login: oidc.issuer and the public address of the port are set.
	OIDC bool
}

// SetupDone reports whether a user exists; until then mirror is in setup mode. Once true it stays true without a
// read of the database: a user is never removed while it is the last admin. An error means the database could not
// be read.
func (w *Web) SetupDone(ctx context.Context) (bool, error) {
	if w.api.hasUsers.Load() {
		return true, nil
	}
	users, err := w.api.st.Users(ctx)
	if err != nil {
		return false, fmt.Errorf("service: the login state: %w", err)
	}
	if len(users) == 0 {
		return false, nil
	}
	w.api.hasUsers.Store(true)
	return true, nil
}

// LoginState reads the login state of the port. It needs no session: the login page shows it to everyone, and it
// names no account but the break-glass admin, whose name is fixed. An error means the database could not be read.
func (w *Web) LoginState(ctx context.Context) (LoginState, error) {
	st := LoginState{LocalAccounts: w.api.settings.Load().Auth.LocalAccounts, OIDC: w.oidc != nil}
	done, err := w.SetupDone(ctx)
	if err != nil || !done {
		return st, err
	}
	st.SetupDone = true
	if w.port != auth.AdminPort {
		return st, nil
	}
	u, err := w.api.st.UserByName(ctx, auth.BreakGlassName)
	switch {
	case err == nil:
		st.BreakGlass = u.Kind == store.UserBreakGlass
	case !errors.Is(err, store.ErrNotFound):
		return LoginState{}, fmt.Errorf("service: the login state: %w", err)
	}
	return st, nil
}

// Viewer is the person of a web UI session, as the header of a page shows it. Language is the choice of the user
// record: a language tag, or "" for browser.
type Viewer struct {
	Name, Role, Language string
}

// SessionViewer returns the person that RequireSession checked for the request of ctx.
func SessionViewer(ctx context.Context) (Viewer, bool) {
	a, ok := SessionActor(ctx)
	if !ok {
		return Viewer{}, false
	}
	p, ok := a.Person()
	if !ok {
		return Viewer{}, false
	}
	return Viewer{Name: p.Name, Role: string(p.Role), Language: p.Language}, true
}

// Caller returns the person of the session of ctx as the caller of the operations of this port: the user port calls
// the user operations, the admin port both. The person does what the role allows now; the session check read the
// role at this request.
func (w *Web) Caller(ctx context.Context) (APICaller, bool) {
	a, ok := SessionActor(ctx)
	if !ok || w.api == nil {
		return APICaller{}, false
	}
	if _, ok := a.Person(); !ok {
		return APICaller{}, false
	}
	port := UserAPIPort
	if w.port == auth.AdminPort {
		port = AdminAPIPort
	}
	return APICaller{actor: a, port: port}, true
}

// MirrorNames returns the names of the mirrors of the settings in force, sorted, for the lists of a form.
func (w *Web) MirrorNames() []string {
	if w.api == nil {
		return nil
	}
	return slices.Sorted(maps.Keys(w.api.Settings().Mirrors))
}

// MirrorType returns the package type of the mirror name of the settings in force, and "" for a mirror that does
// not exist.
func (w *Web) MirrorType(name string) string {
	if w.api == nil {
		return ""
	}
	if m := w.api.Settings().Mirrors[name]; m != nil {
		return m.Type
	}
	return ""
}

// ApproveOwnRequest is policy.approve_own_request: while it is on, a person may approve the own request and grant
// an exemption without a request.
func (w *Web) ApproveOwnRequest() bool {
	if w.api == nil {
		return false
	}
	on := w.api.Settings().Policy.ApproveOwnRequest
	return on != nil && *on
}

// AckOutcome is the result of the acknowledgment of one alert: Refused is empty when it was acknowledged, and
// otherwise one of not-found, ended, measured, own-action, or refused.
type AckOutcome struct {
	ID, Refused string
}

// AcknowledgeAlerts acknowledges the alerts ids with one note as the person of who on the admin web UI (decision
// 0051). Each refused alert is named in the outcomes while the others are acknowledged.
func (w *Web) AcknowledgeAlerts(ctx context.Context, who APICaller, ids []string, note string) ([]AckOutcome,
	error) {
	p, err := sessionPerson(who)
	if err != nil {
		return nil, err
	}
	if err := w.api.Require(who, "alerts.write"); err != nil {
		return nil, err
	}
	if w.api.alerts == nil || who.port != AdminAPIPort {
		return nil, NewProblem(ProblemForbidden, "alerts are acknowledged on the admin web UI only")
	}
	by, err := alerts.Person(p.ID, string(p.Role), clientAddress(ctx))
	if err != nil {
		return nil, NewProblem(ProblemForbidden, "only a security admin or an admin acknowledges an alert")
	}
	got, err := w.api.alerts.Acknowledge(ctx, by, ids, note)
	switch {
	case errors.Is(err, alerts.ErrNote):
		return nil, NewProblem(ProblemInvalidRequest, err.Error())
	case err != nil:
		w.log.Error("an acknowledgment in the web UI failed", "category", "web-ui")
		return nil, NewProblem(ProblemInternal, "nothing was acknowledged; the log of the node has the details")
	}
	out := make([]AckOutcome, 0, len(got))
	for _, o := range got {
		out = append(out, AckOutcome{ID: o.ID, Refused: ackRefusal(o.Err)})
	}
	return out, nil
}

func ackRefusal(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, alerts.ErrNotFound):
		return "not-found"
	case errors.Is(err, alerts.ErrEnded):
		return "ended"
	case errors.Is(err, alerts.ErrMeasured):
		return "measured"
	case errors.Is(err, alerts.ErrOwnAction):
		return "own-action"
	}
	return "refused"
}

// LanguageBrowser is the language choice that lets the header Accept-Language decide.
const LanguageBrowser = auth.LanguageBrowser

// SetLanguage stores the language choice of the person of the session of ctx, with the audit log entry
// user.language (decision 0067). The caller checks the choice against the languages of the UI first.
func (w *Web) SetLanguage(ctx context.Context, choice string) error {
	a, ok := SessionActor(ctx)
	if !ok {
		return fmt.Errorf("service: %w: no session", auth.ErrUnauthenticated)
	}
	if err := w.m.SetLanguage(ctx, a, choice); err != nil {
		w.log.Error("the language choice was not stored", "port", string(w.port), "cause", authFailure(err))
		return err
	}
	return nil
}
