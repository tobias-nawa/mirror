// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"crypto/sha256"
	"fmt"
	"sync"
	"time"
)

// The waits after failed logins (docs/concepts/05-roles-and-auth.md, "Local accounts"), after NIST SP 800-63B-4,
// section 3.2.2 (https://pages.nist.gov/800-63-4/sp800-63b.html): from the 5th failure in a row the next try waits
// 30 seconds, doubling with each failure up to 1 hour, and the 100th failure disables the password.
const (
	freeTries      = 5
	firstWait      = 30 * time.Second
	longestWait    = time.Hour
	disableAtFails = 100
)

// maxUnknownNames bounds the streaks of names that are no account, which anyone can make up. It is the size of the
// table of client addresses in docs/concepts/08-api.md ("Limits"). The streak of an account is never dropped.
const maxUnknownNames = 10000

// WaitError is the answer to a login that failed after the 5th failure in a row, or that came during the wait: the
// count of failures and the time until the next try. A wrong user name gets the same answer as a wrong password.
// It wraps ErrUnauthenticated.
type WaitError struct {
	Failures int
	Wait     time.Duration
}

func (e *WaitError) Error() string {
	return fmt.Sprintf("login failed: %d failures; next try in %d s", e.Failures, int64(e.Wait/time.Second))
}

// Unwrap returns ErrUnauthenticated.
func (e *WaitError) Unwrap() error { return ErrUnauthenticated }

// waitAfter returns the wait after fails failures in a row.
func waitAfter(fails int) time.Duration {
	if fails < freeTries {
		return 0
	}
	// 30 s doubled 7 times is over an hour, so the shift stays small.
	if n := fails - freeTries; n < 7 {
		return min(firstWait<<n, longestWait)
	}
	return longestWait
}

// waitKey names an account by its user id, or a name that is no account by the SHA-256 of its lower-case form,
// so the table holds no name that someone typed, which may be a password.
type waitKey struct {
	user int64
	name [32]byte
}

// streak is the failures in a row of one key.
type streak struct {
	fails int
	// next is the earliest time of the next try.
	next time.Time
	// busy is set while a try of the key runs, so tries sent at the same moment are refused, not checked in parallel.
	busy bool
	seen time.Time
}

// loginWaits is node state in memory: on a single node it is the count of decision 0061 that the leader keeps.
type loginWaits struct {
	mu      sync.Mutex
	streaks map[waitKey]*streak
	unknown int
}

func newLoginWaits() *loginWaits { return &loginWaits{streaks: map[waitKey]*streak{}} }

func accountKey(id int64) waitKey { return waitKey{user: id} }

// nameKey is the key of a name that is no account, without ASCII case as the schema compares names.
func nameKey(name string) waitKey {
	b := []byte(name)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return waitKey{name: sha256.Sum256(b)}
}

// begin starts a try of k at now. It returns a *WaitError while the wait runs or another try of k is under way;
// otherwise the caller ends the try with fail or succeed.
func (w *loginWaits) begin(k waitKey, now time.Time) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := w.streaks[k]
	if s == nil {
		if k.user == 0 && !w.makeRoom() {
			return &WaitError{Wait: time.Second}
		}
		s = &streak{}
		w.streaks[k] = s
		if k.user == 0 {
			w.unknown++
		}
	}
	s.seen = now
	switch {
	case s.busy:
		return &WaitError{Failures: s.fails, Wait: max(s.next.Sub(now), time.Second)}
	case now.Before(s.next):
		return &WaitError{Failures: s.fails, Wait: roundUp(s.next.Sub(now))}
	}
	s.busy = true
	return nil
}

// makeRoom drops the streak of the unknown name seen longest ago when the table is full, and reports whether there
// is room. A streak with a try under way stays.
func (w *loginWaits) makeRoom() bool {
	if w.unknown < maxUnknownNames {
		return true
	}
	var oldest waitKey
	var at time.Time
	found := false
	for k, s := range w.streaks {
		if k.user == 0 && !s.busy && (!found || s.seen.Before(at)) {
			oldest, at, found = k, s.seen, true
		}
	}
	if found {
		delete(w.streaks, oldest)
		w.unknown--
	}
	return found
}

// fail ends the try of k as a failure at now and returns the failures in a row and the wait before the next try.
func (w *loginWaits) fail(k waitKey, now time.Time) (int, time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := w.streaks[k]
	if s == nil {
		return 0, 0
	}
	s.busy = false
	s.fails++
	wait := waitAfter(s.fails)
	s.next = now.Add(wait)
	return s.fails, wait
}

// succeed ends the try of k with the right password, which ends the streak.
func (w *loginWaits) succeed(k waitKey) { w.reset(k) }

// abort ends the try of k without a result, when the check could not run; the count stays.
func (w *loginWaits) abort(k waitKey) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if s := w.streaks[k]; s != nil {
		s.busy = false
	}
}

// reset ends the streak of k: after a login with the right password, and after an admin set a new password.
func (w *loginWaits) reset(k waitKey) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.streaks[k]; ok && k.user == 0 {
		w.unknown--
	}
	delete(w.streaks, k)
}

// roundUp returns d in whole seconds, rounded up, so a client that waits the shown time is never early.
func roundUp(d time.Duration) time.Duration {
	return (d + time.Second - 1).Truncate(time.Second)
}
