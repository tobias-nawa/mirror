// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"fmt"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// SessionPerson returns the person of a session, and ErrForbidden for every other caller. The actions on one's own
// password, sessions, and tokens need the person (docs/concepts/08-api.md, "Users, tokens, and sessions"): a
// token, also a personal one, is refused, and so is an operator on the host, who has no account of its own.
func SessionPerson(a Actor) (Person, error) {
	if a.person == nil {
		return Person{}, fmt.Errorf("%w: only a logged-in person does this, never a token", ErrForbidden)
	}
	return *a.person, nil
}

// SessionInfo describes a session without its id: Ref names it.
type SessionInfo struct {
	Ref       string
	UserID    int64
	Port      Port
	CreatedAt time.Time
	ExpiresAt time.Time
	// LastSeen is the last request of the session on this node; zero when this node saw none.
	LastSeen time.Time
}

// mayManageSessions allows by to see and end the sessions of user id: the person of a session for their own, and a
// caller with users.write, a logged-in admin or an operator on the host, for every user. No token holds users.write.
func mayManageSessions(by Actor, id int64) error {
	if by.person != nil && by.person.ID == id {
		return nil
	}
	return Allow(by, UsersWrite, "")
}

// Sessions returns the sessions of user id, or of every user when id is 0, for by. It needs users.write, or for
// one's own sessions a session.
func (m *Manager) Sessions(ctx context.Context, by Actor, id int64) ([]SessionInfo, error) {
	check := mayManageSessions(by, id)
	if id == 0 {
		check = Allow(by, UsersWrite, "")
	}
	if check != nil {
		return nil, check
	}
	all, err := m.st.Sessions(ctx)
	if err != nil {
		return nil, unavailable(err)
	}
	var out []SessionInfo
	for _, s := range all {
		if id == 0 || s.UserID == id {
			out = append(out, SessionInfo{Ref: sessionRef(s.IDSHA256), UserID: s.UserID, Port: Port(s.Port),
				CreatedAt: s.CreatedAt, ExpiresAt: s.ExpiresAt, LastSeen: s.LastSeen})
		}
	}
	return out, nil
}

// EndSession ends the session named ref, with a session.end entry. It needs users.write, or for one's own session a
// session.
func (m *Manager) EndSession(ctx context.Context, by Actor, ref string) error {
	// A caller who is no person needs users.write before the lookup, so a token learns nothing about a reference.
	if by.person == nil {
		if err := Allow(by, UsersWrite, ""); err != nil {
			return err
		}
	}
	all, err := m.st.Sessions(ctx)
	if err != nil {
		return unavailable(err)
	}
	var found []store.Session
	for _, s := range all {
		if sessionRef(s.IDSHA256) == ref {
			found = append(found, s)
		}
	}
	// A reference has 64 bits, so two sessions with one reference are a damaged table, not a choice to make.
	if len(found) != 1 {
		return fmt.Errorf("session %q: %w", ref, store.ErrNotFound)
	}
	s := found[0]
	if err := mayManageSessions(by, s.UserID); err != nil {
		return err
	}
	return m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		ended, err := a.EndSession(ctx, s.IDSHA256)
		if err != nil {
			return err
		}
		if !ended {
			return fmt.Errorf("session %q: %w", ref, store.ErrNotFound)
		}
		return m.record(ctx, a, by, KindSessionEnd, nil, append(sessionNotes(s),
			Note{Name: "reason", Value: endedBy(by, s.UserID)})...)
	})
}

// EndSessions ends every session of user id, on both ports, with one session.end entry, and returns how many ended.
// It needs users.write, or for one's own sessions a session. With no session it writes nothing.
func (m *Manager) EndSessions(ctx context.Context, by Actor, id int64) (int64, error) {
	if err := mayManageSessions(by, id); err != nil {
		return 0, err
	}
	var n int64
	err := m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		u, err := a.User(ctx, id)
		if err != nil {
			return err
		}
		if n, err = a.EndSessions(ctx, id); err != nil || n == 0 {
			return err
		}
		return m.record(ctx, a, by, KindSessionEnd, nil, append(userNotes(id, u.Name), sessionsNote(n),
			Note{Name: "reason", Value: endedBy(by, id)})...)
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// endedBy is the reason of a session.end entry that a caller wrote: own for the user, admin for anyone else.
func endedBy(by Actor, id int64) string {
	if by.person != nil && by.person.ID == id {
		return "own"
	}
	return "admin"
}

// SweepSessions ends every session that is past its idle timeout or its lifetime, each with a session.end entry by
// mirror itself, and returns how many ended. A session that is over is refused at its next request anyway; the
// sweep removes the sessions whose browser never comes back, so the table and the counts of open sessions stay true.
func (m *Manager) SweepSessions(ctx context.Context) (int, error) {
	all, err := m.st.Sessions(ctx)
	if err != nil {
		return 0, unavailable(err)
	}
	now := m.now()
	ended := 0
	for _, s := range all {
		u, err := m.st.User(ctx, s.UserID)
		if err != nil {
			return ended, unavailable(err)
		}
		reason := m.over(s, u, now)
		if reason == "" {
			continue
		}
		if err := m.endByTime(ctx, Origin{}, s, reason); err != nil {
			return ended, err
		}
		ended++
	}
	return ended, nil
}
