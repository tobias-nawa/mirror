// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// sweepEvery is the interval of the sweep: a session that is over is refused at its next request anyway, so the
// sweep only keeps the table and the counts of open sessions close to the truth.
const sweepEvery = 5 * time.Minute

// SweepSessions ends, in one statement, every session past its lifetime or its idle timeout, with one session.end
// entry by mirror itself that counts them, and returns how many ended. While auth.local_accounts is off it ends the
// sessions of local accounts too, and it writes the entry of each wait after failed logins that ended with tries
// refused during it.
func (m *Manager) SweepSessions(ctx context.Context) (int64, error) {
	now := m.now()
	set := m.settings()
	cut := store.SessionCut{Now: now, CreatedBefore: now.Add(-set.MaxSessionAge), IdleBefore: now.Add(-set.IdleTimeout)}
	bgAge, bgIdle := m.lifetimes(true)
	cut.BreakGlassCreatedBefore, cut.BreakGlassIdleBefore = now.Add(-bgAge), now.Add(-bgIdle)
	var n int64
	err := m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		var err error
		if n, err = a.EndSessionsOver(ctx, cut); err != nil || n == 0 {
			return err
		}
		return m.record(ctx, a, SystemActor(Origin{}), KindSessionEnd, nil, sessionsNote(n),
			Note{Name: "reason", Value: "sweep"})
	})
	if err != nil {
		return 0, unwritten(err)
	}
	if !set.LocalAccounts {
		local, err := m.endLocalSessions(ctx)
		n += local
		if err != nil {
			return n, err
		}
	}
	ended := m.waits.ended(now)
	for i, e := range ended {
		if err := m.recordWaitEnded(ctx, e); err != nil {
			// The counts not yet written go back, so the next sweep or try writes them.
			m.waits.putBack(ended[i:])
			return n, err
		}
	}
	return n, nil
}

// endLocalSessions ends every session of a local account, with one session.end entry by mirror itself, and returns
// how many ended.
func (m *Manager) endLocalSessions(ctx context.Context) (int64, error) {
	var n int64
	err := m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		var err error
		if n, err = a.EndSessionsOfKind(ctx, store.UserLocal); err != nil || n == 0 {
			return err
		}
		return m.record(ctx, a, SystemActor(Origin{}), KindSessionEnd, nil, sessionsNote(n),
			Note{Name: "reason", Value: string(EndLocalAccountsOff)})
	})
	if err != nil {
		return 0, unwritten(err)
	}
	return n, nil
}

// RunSweeps runs SweepSessions at once and then every 5 minutes until ctx ends. It hands each error to report,
// which logs it; the next sweep tries again.
func (m *Manager) RunSweeps(ctx context.Context, report func(error)) {
	t := time.NewTicker(sweepEvery)
	defer t.Stop()
	m.sweepLoop(ctx, t.C, report)
}

// sweepLoop sweeps at once and at each tick until ctx ends.
func (m *Manager) sweepLoop(ctx context.Context, tick <-chan time.Time, report func(error)) {
	for {
		if _, err := m.SweepSessions(ctx); err != nil && ctx.Err() == nil {
			report(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick:
		}
	}
}
