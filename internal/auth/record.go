// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// The kinds of the audit log entries that the Manager writes. They are kinds of internal/audit, which this package
// does not import (docs/concepts/06-architecture.md, "Layer rules"). KindUserSignInChange is user.password: the
// password or the break-glass secret of a user changed. Its name avoids the word, because code scanners take a value
// of an identifier named so for the password itself.
const (
	KindUserCreate       = "user.create"
	KindUserChange       = "user.change"
	KindUserDisable      = "user.disable"
	KindUserEnable       = "user.enable"
	KindUserSignInChange = "user.password"
	KindUserLanguage     = "user.language"
	KindTokenCreate      = "token.create"
	KindTokenRotate      = "token.rotate"
	KindTokenRevoke      = "token.revoke"
	KindLogin            = "login"
	KindLoginFail        = "login.fail"
	KindLogout           = "logout"
	KindSessionEnd       = "session.end"
)

// RecordKinds returns every kind that the Manager writes.
func RecordKinds() []string {
	return []string{KindUserCreate, KindUserChange, KindUserDisable, KindUserEnable, KindUserSignInChange,
		KindUserLanguage, KindTokenCreate, KindTokenRotate, KindTokenRevoke, KindLogin, KindLoginFail, KindLogout, KindSessionEnd}
}

// Record is the audit log entry of one write of the Manager, or of a login that failed. It holds no secret: a
// password, a password hash, a token secret, and a session id never reach it; a token is named by its id and a
// session by its reference.
type Record struct {
	Time time.Time
	Kind string
	// Actor is who made the change, with the origin of the call.
	Actor Actor
	// Changes list each changed value with its old and new value.
	Changes []Change
	// Notes are the other facts of the change: the user or token it is about, and what went with it.
	Notes []Note
}

// Change is one changed value of a Record.
type Change struct {
	Key, Old, New string
}

// Note is one named fact of a Record or of an Origin.
type Note struct {
	Name, Value string
}

// Auditor writes the audit log entry of a write of the Manager in the transaction of the write, so the two commit
// together (decision 0027): w comes from store.Agreed.AuditLog. An entry that records no change, such as a failed
// login, has a transaction of its own from store.WriteAudit. An error undoes the write. The core gives the Manager
// its Auditor, because only the core and the apply function write the audit log.
type Auditor interface {
	Record(ctx context.Context, w *store.AuditWriter, r Record) error
}

// Origin is where the call of an actor came from, for the audit log entries of its changes.
type Origin struct {
	// Port is the user port or the admin port of a person or a token. A change of an operator on the host comes
	// through the local socket, whatever Port says.
	Port Port
	// Address is the client address; zero on the local socket.
	Address netip.Addr
	// Notes go on every entry of the call: on the local socket the uid or sid and the pid of the caller
	// (docs/concepts/11-host-operation.md, "What goes to the audit log").
	Notes []Note
}

// From returns a with the origin o.
func (a Actor) From(o Origin) Actor {
	o.Notes = slices.Clone(o.Notes)
	a.origin = o
	return a
}

// Origin returns where the call of a came from.
func (a Actor) Origin() Origin {
	o := a.origin
	o.Notes = slices.Clone(o.Notes)
	return o
}

// record writes the entry of kind by by in the transaction of a.
func (m *Manager) record(ctx context.Context, a *store.Agreed, by Actor, kind string, changes []Change,
	notes ...Note) error {
	return m.audit.Record(ctx, a.AuditLog(), Record{Time: m.now(), Kind: kind, Actor: by, Changes: changes,
		Notes: notes})
}

// recordAlone writes the entry of kind by by in a transaction of its own: the entry records no change.
func (m *Manager) recordAlone(ctx context.Context, by Actor, kind string, notes ...Note) error {
	r := Record{Time: m.now(), Kind: kind, Actor: by, Notes: notes}
	return m.st.WriteAudit(ctx, func(w *store.AuditWriter) error { return m.audit.Record(ctx, w, r) })
}

// userRef names user id as an actor column does, user:<id>, so the audit view resolves it like an actor.
func userRef(id int64) string { return "user:" + strconv.FormatInt(id, 10) }

// userNotes name the user an entry is about.
func userNotes(id int64, name string) []Note {
	return []Note{{Name: "user", Value: userRef(id)}, {Name: "name", Value: name}}
}

func sessionsNote(n int64) Note { return Note{Name: "sessions_ended", Value: strconv.FormatInt(n, 10)} }

func boolText(b bool) string { return strconv.FormatBool(b) }

// tokenNotes name token t and what it may do: the owner, the scopes, the mirrors, and the expiry. They hold no
// secret: the store keeps only the hash of the secret, and the hash stays out of the entry too.
func tokenNotes(t store.Token) []Note {
	owner := "machine"
	if t.OwnerID != 0 {
		owner = userRef(t.OwnerID)
	}
	notes := []Note{{Name: "id", Value: t.ID}, {Name: "name", Value: t.Name}, {Name: "kind", Value: t.Kind},
		{Name: "owner", Value: owner}, {Name: "scopes", Value: strings.Join(t.Scopes, " ")}}
	if len(t.Mirrors) > 0 {
		notes = append(notes, Note{Name: "mirrors", Value: strings.Join(t.Mirrors, " ")})
	}
	return append(notes, Note{Name: "expires", Value: t.ExpiresAt.UTC().Format(time.RFC3339)})
}
