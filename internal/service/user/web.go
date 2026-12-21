// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package user

import (
	"context"

	"github.com/tobias-nawa/mirror/internal/service"
)

// The parts of the core that the web UIs mount: the login, the logout, and the session check of one port, the
// login state that the login page shows, the person of a session, and the language choice. internal/userweb and
// internal/adminweb name them through this package only (docs/concepts/06-architecture.md, "Layer rules").
type (
	Web         = service.Web
	LoginState  = service.LoginState
	LoginResult = service.LoginResult
	LoginCode   = service.LoginCode
	Viewer      = service.Viewer
)

// The codes of a login.
const (
	LoginOK             = service.LoginOK
	LoginWrong          = service.LoginWrong
	LoginWait           = service.LoginWait
	LoginNoAdminRole    = service.LoginNoAdminRole
	LoginUnknownRole    = service.LoginUnknownRole
	LoginAddressLocked  = service.LoginAddressLocked
	LoginUnavailable    = service.LoginUnavailable
	LoginFormUnreadable = service.LoginFormUnreadable
	LoginToken          = service.LoginToken
	LoginRedirect       = service.LoginRedirect
	LoginOIDCOff        = service.LoginOIDCOff
	LoginOIDCOnly       = service.LoginOIDCOnly
	LoginOIDCNoAnswer   = service.LoginOIDCNoAnswer
	LoginOIDCNoRole     = service.LoginOIDCNoRole
	LoginOIDCExpired    = service.LoginOIDCExpired
	LoginOIDCRefused    = service.LoginOIDCRefused
)

// The paths of the OIDC login.
const (
	OIDCStartPath    = service.OIDCStartPath
	OIDCCallbackPath = service.OIDCCallbackPath
)

// LanguageBrowser is the language choice that lets the header Accept-Language decide.
const LanguageBrowser = service.LanguageBrowser

// LoginCodes returns every code of a login.
func LoginCodes() []LoginCode { return service.LoginCodes() }

// SessionViewer returns the person that the session check of a web UI put into ctx.
func SessionViewer(ctx context.Context) (Viewer, bool) { return service.SessionViewer(ctx) }

// LocalPath reports whether p is a path of the same origin that a web UI may send the browser back to.
func LocalPath(p string) (string, bool) { return service.LocalPath(p) }

// The types of the changes that only the web UIs make: tokens, accounts, and the acknowledgment of alerts.
type (
	TokenRequest     = service.TokenRequest
	TokenForm        = service.TokenForm
	IssuedToken      = service.IssuedToken
	NewUser          = service.NewUser
	BreakGlassSecret = service.BreakGlassSecret
	AckOutcome       = service.AckOutcome
)

// Refusal returns the status code and the message of an error of an operation, for the line of a page that names
// why a change was refused. An error that is no problem of the core gets the message of an internal error, which
// names nothing of the request.
func Refusal(err error) (status int, detail string) {
	p := service.AsProblem(err)
	return p.Status(), p.Detail
}
