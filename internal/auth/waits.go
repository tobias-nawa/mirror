// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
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

// unknownBuckets is the size of the fixed table of the streaks of names that are no account, which anyone can make
// up. A name goes to the bucket of its keyed hash, so names that share a bucket share a streak: that only makes the
// waits stricter, and the table never drops a streak, which would let a sprayer tell a name that is no account from
// one whose streak stays. 65536 buckets keep a typo of a person apart from a spray in practice, in about 3 MiB; a
// spray has to put far more names into a wait before every bucket waits.
const unknownBuckets = 1 << 16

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

// waitKey names an account by its user id, or a name that is no account by its bucket, so the table holds no name
// that someone typed, which may be a password.
type waitKey struct {
	user   int64
	bucket int
}

// streak is the failures in a row of one key.
type streak struct {
	fails int
	// next is the earliest time of the next try.
	next time.Time
	// busy is set while a try of the key runs, so tries sent at the same moment are refused, not checked in parallel.
	busy bool
	// refused counts the tries refused since the last failure: during the wait, or while another try ran.
	refused int
}

// refusal is the answer of begin to a try that may not run: the answer for the client, and whether it is the first
// refusal since the last failure, which alone writes an audit log entry.
type refusal struct {
	answer *WaitError
	first  bool
}

// waitsEnded is a wait that ended with tries refused during it: its key and their count, for one audit log entry.
type waitsEnded struct {
	key     waitKey
	refused int
}

// loginWaits is node state in memory: on a single node it is the count of decision 0061 that the leader keeps.
type loginWaits struct {
	mu       sync.Mutex
	accounts map[int64]*streak
	unknown  [unknownBuckets]streak
	// secret keys the hash of a name to its bucket: random for each process, so nobody picks names of one bucket.
	secret [32]byte
}

// newLoginWaits returns empty waits with a secret from r, which is crypto/rand outside tests.
func newLoginWaits(r io.Reader) (*loginWaits, error) {
	w := &loginWaits{accounts: map[int64]*streak{}}
	if _, err := io.ReadFull(r, w.secret[:]); err != nil {
		return nil, fmt.Errorf("make the key of the login waits: read random bytes: %w", err)
	}
	return w, nil
}

func accountKey(id int64) waitKey { return waitKey{user: id} }

// nameKey is the key of a name that is no account: the bucket of the HMAC-SHA256 of the name without ASCII case, as
// the schema compares names.
func (w *loginWaits) nameKey(name string) waitKey {
	b := []byte(name)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	h := hmac.New(sha256.New, w.secret[:])
	h.Write(b)
	clear(b)
	sum := h.Sum(nil)
	return waitKey{bucket: int(binary.BigEndian.Uint32(sum) % unknownBuckets)}
}

// streak returns the streak of k, made for an account when it has none. The caller holds mu.
func (w *loginWaits) streak(k waitKey) *streak {
	if k.user == 0 {
		return &w.unknown[k.bucket]
	}
	s := w.accounts[k.user]
	if s == nil {
		s = &streak{}
		w.accounts[k.user] = s
	}
	return s
}

// begin starts a try of k at now. While the wait runs or another try of k is under way, it returns the refusal;
// otherwise the caller ends the try with fail, succeed, or abort. A try after a wait with refused tries returns that
// wait as ended, for its entry.
func (w *loginWaits) begin(k waitKey, now time.Time) (*refusal, *waitsEnded) {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := w.streak(k)
	var answer *WaitError
	switch {
	case s.busy:
		answer = &WaitError{Failures: s.fails, Wait: max(roundUp(s.next.Sub(now)), time.Second)}
	case now.Before(s.next):
		answer = &WaitError{Failures: s.fails, Wait: roundUp(s.next.Sub(now))}
	}
	if answer != nil {
		s.refused++
		return &refusal{answer: answer, first: s.refused == 1}, nil
	}
	s.busy = true
	return nil, takeEnded(k, s)
}

// takeEnded returns the wait of s as ended when tries were refused during it, and starts the count again.
func takeEnded(k waitKey, s *streak) *waitsEnded {
	if s.refused == 0 {
		return nil
	}
	n := s.refused
	s.refused = 0
	return &waitsEnded{key: k, refused: n}
}

// ended returns the waits that are over at now with tries refused during them, and starts their counts again.
func (w *loginWaits) ended(now time.Time) []waitsEnded {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []waitsEnded
	add := func(k waitKey, s *streak) {
		if !s.busy && !now.Before(s.next) {
			if e := takeEnded(k, s); e != nil {
				out = append(out, *e)
			}
		}
	}
	for i := range w.unknown {
		add(waitKey{bucket: i}, &w.unknown[i])
	}
	for id, s := range w.accounts {
		add(accountKey(id), s)
	}
	return out
}

// fail ends the try of k as a failure at now and returns the failures in a row and the wait before the next try.
func (w *loginWaits) fail(k waitKey, now time.Time) (int, time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := w.streak(k)
	s.busy = false
	s.fails++
	wait := waitAfter(s.fails)
	s.next = now.Add(wait)
	return s.fails, wait
}

// succeed ends the try of k with the right password, which ends the streak.
// The count of tries refused while the try ran stays, so their entry is written as after a wait.
func (w *loginWaits) succeed(k waitKey) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if k.user == 0 {
		w.unknown[k.bucket].busy = false
		return
	}
	s := w.accounts[k.user]
	if s == nil || s.refused == 0 {
		delete(w.accounts, k.user)
		return
	}
	*s = streak{refused: s.refused}
}

// putBack adds the counts of waits whose entry could not be written back to their streaks, for the next try.
func (w *loginWaits) putBack(es []waitsEnded) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, e := range es {
		w.streak(e.key).refused += e.refused
	}
}

// abort ends the try of k without a result, when the check could not run; the count stays.
func (w *loginWaits) abort(k waitKey) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.streak(k).busy = false
}

// reset ends the streak of account k: after a login with the right password, and after an admin set a new password.
// The streak of a bucket is shared by names, so a success of one name never clears it.
func (w *loginWaits) reset(k waitKey) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if k.user == 0 {
		w.unknown[k.bucket].busy = false
		return
	}
	delete(w.accounts, k.user)
}

// roundUp returns d in whole seconds, rounded up, so a client that waits the shown time is never early.
func roundUp(d time.Duration) time.Duration {
	return (d + time.Second - 1).Truncate(time.Second)
}
