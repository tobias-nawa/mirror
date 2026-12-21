// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"
)

// The errors of a check. A server answers ErrUnauthenticated with 401, ErrForbidden with 403, and ErrUnavailable
// with 503 (docs/concepts/05-roles-and-auth.md, "Fail closed").
var (
	// ErrUnauthenticated means no valid credential: no token, an unknown one, a wrong secret or password, or a
	// disabled account. The error does not say which.
	ErrUnauthenticated = errors.New("not authenticated")
	// ErrForbidden means the caller is known and lacks the role or scope.
	ErrForbidden = errors.New("not allowed")
	// ErrUnavailable means the database could not be read while a credential was checked. The request is
	// refused, never let through.
	ErrUnavailable = errors.New("credentials cannot be checked now")
)

// End is how a token stopped working.
type End int

// The ends of a token.
const (
	Expired End = iota
	Revoked
	// Rotated is the end of the overlap after a rotation.
	Rotated
)

// EndedError is the error for an expired, revoked, or rotated token whose secret was right. It wraps
// ErrUnauthenticated.
type EndedError struct {
	Name string
	At   time.Time
	End  End
}

func (e *EndedError) Error() string {
	day := e.At.UTC().Format(time.DateOnly)
	switch e.End {
	case Revoked:
		return fmt.Sprintf("token %s was revoked on %s; create a new one", e.Name, day)
	case Rotated:
		return fmt.Sprintf("token %s was rotated and stopped working on %s; use the new token", e.Name, day)
	}
	return fmt.Sprintf("token %s expired on %s; create a new one", e.Name, day)
}

// Unwrap returns ErrUnauthenticated.
func (e *EndedError) Unwrap() error { return ErrUnauthenticated }

// Person is a user as a check sees it.
type Person struct {
	ID   int64
	Name string
	Role Role
	// BreakGlass marks the break-glass admin.
	BreakGlass bool
	// MustChangePassword is set after a login with a password that an admin set: the login page asks for a new
	// password before anything else.
	MustChangePassword bool
	// Language is the user's choice of language for the web UIs, or "" for "browser" (decision 0067).
	Language string
}

// Credential is a valid token as a check sees it.
type Credential struct {
	ID   string
	Name string
	Kind TokenKind
	// Owner is the user of a personal token, as that user is now; nil for a machine token.
	Owner  *Person
	Scopes []Scope
	// Mirrors limits a pull token to these mirrors; empty means every mirror.
	Mirrors []string
}

// Actor is who is calling: a logged-in person, a token, or an operator on the host through the local socket.
// Exactly one of the three is set. Two more actors only name the author of an audit log entry and may do nothing:
// the client address of a login that failed, and mirror itself, which ends a session after its time.
type Actor struct {
	person *Person
	token  *Credential
	local  string
	client bool
	system bool
	// origin is where the call came from, for the audit log; set with From.
	origin Origin
}

// PersonActor is a person with a session. The caller has checked the session and that the user is enabled.
func PersonActor(p Person) Actor { return Actor{person: &p} }

// LocalActor is an operator on the host, named by the operating system user of the local socket (decision 0034).
func LocalActor(osUser string) Actor { return Actor{local: osUser} }

// clientActor is the client at the address of o, which sent a login that failed.
func clientActor(o Origin) Actor { return Actor{client: true}.From(o) }

// SystemActor is mirror itself, which ends a session after its time, with the origin of the request that found the
// session over, or none for a sweep. It may do nothing: Allow refuses it every scope.
func SystemActor(o Origin) Actor { return Actor{system: true}.From(o) }

// tokenActor is a token that Authenticate checked.
func tokenActor(c Credential) Actor { return Actor{token: &c} }

// Name names the actor in actor columns and the audit log by a stable id: user:<user id>, token:<token id>, or
// local:<operating system user>; a failed login is address:<client address>, and mirror itself is system. The audit
// view resolves the ids to names.
func (a Actor) Name() string {
	switch {
	case a.client && a.origin.Address.IsValid():
		return "address:" + a.origin.Address.Unmap().WithZone("").String()
	case a.system:
		return "system"
	case a.person != nil:
		return "user:" + strconv.FormatInt(a.person.ID, 10)
	case a.token != nil:
		return "token:" + a.token.ID
	case a.local != "":
		return "local:" + a.local
	}
	return ""
}

// Person returns the person of a session, or the owner of a personal token, and whether there is one.
func (a Actor) Person() (Person, bool) {
	switch {
	case a.person != nil:
		return *a.person, true
	case a.token != nil && a.token.Owner != nil:
		return *a.token.Owner, true
	}
	return Person{}, false
}

// Token returns the credential of a token actor, and whether the actor is a token.
func (a Actor) Token() (Credential, bool) {
	if a.token == nil {
		return Credential{}, false
	}
	return *a.token, true
}

// IsLocal reports whether the actor is an operator on the host.
func (a Actor) IsLocal() bool { return a.local != "" }

// IsSystem reports whether the actor is mirror itself.
func (a Actor) IsSystem() bool { return a.system }

// Allow answers whether actor a may use scope s on the mirror named mirror; mirror is empty for an action that is
// not about one mirror. It returns nil, or an error that wraps ErrForbidden.
//
//   - An operator on the host may do everything but pull: whoever may open the socket is trusted like the host.
//   - A person may do what the role grants.
//   - A token may do what its scopes say, and a personal token no more than its owner's role grants now. No token
//     may manage users, tokens, or login settings or acknowledge an alert, and a machine token cannot approve or
//     release.
func Allow(a Actor, s Scope, mirror string) error {
	if _, err := ParseScope(string(s)); err != nil {
		return fmt.Errorf("%w: %v", ErrForbidden, err)
	}
	var ok bool
	switch {
	case a.local != "":
		ok = s != Pull
	case a.person != nil:
		ok = a.person.Role.Has(s)
	case a.token != nil:
		ok = tokenAllows(*a.token, s, mirror)
	}
	if !ok {
		return fmt.Errorf("%w: %s needs %s", ErrForbidden, a.Name(), s)
	}
	return nil
}

func tokenAllows(c Credential, s Scope, mirror string) bool {
	if !slices.Contains(c.Scopes, s) || !tokenMayHold(c.Kind, c.Owner == nil, s) {
		return false
	}
	if c.Owner != nil && !c.Owner.Role.Has(s) {
		return false
	}
	return len(c.Mirrors) == 0 || slices.Contains(c.Mirrors, mirror)
}

// Port is a listener of mirror.
type Port string

// The ports that take a credential.
const (
	RepositoryPort Port = "repository"
	UserPort       Port = "user"
	AdminPort      Port = "admin"
	MetricsPort    Port = "metrics"
)

// TokenUsableOn reports whether a token actor may send a request on port p. Each credential works in one place
// only: a pull token on the repository port, an API token on the user and admin APIs and, with metrics.read, on
// the metrics port. A person or an operator on the host is not a token and gets false.
func TokenUsableOn(a Actor, p Port) bool {
	c, ok := a.Token()
	if !ok {
		return false
	}
	switch p {
	case RepositoryPort:
		return c.Kind == PullToken
	case UserPort, AdminPort:
		return c.Kind == APIToken
	case MetricsPort:
		return c.Kind == APIToken && Allow(a, MetricsRead, "") == nil
	}
	return false
}
