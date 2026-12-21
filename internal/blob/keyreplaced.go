// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"time"
)

// replacedName is the file in the storage folder that a replacement of the key leaves for the next start, which
// writes the audit log entry and removes it (docs/concepts/11-host-operation.md, Replace the key of encrypted
// blobs). mirror is stopped during a replacement and cannot write the audit log itself.
const replacedName = "key-replaced"

// MaxActor is the longest actor a KeyReplacement holds: "local:" and the 256 bytes of an id that audit accepts.
const MaxActor = 6 + 256

// The layout of replacedName: a magic, the run id, the time of the first run in Unix seconds, the number of blobs
// removed, a byte that is 1 when the last run finished, the id of the new key, the length of the actor, and the
// actor padded with zero bytes. One fixed size means a cut or a grown file is refused, not read in part.
const (
	replacedMagic = "mirror-keyrepl-1"
	runIDSize     = 16
	replacedSize  = len(replacedMagic) + runIDSize + 8 + 8 + 1 + sha256.Size + 2 + MaxActor
)

// ErrReplacedDamaged means the file key-replaced is not a record of a replacement.
var ErrReplacedDamaged = errors.New("key-replaced is not a record of a key replacement")

// ErrReplacementNotLogged means a finished replacement waits for the start that logs it.
var ErrReplacementNotLogged = errors.New("an earlier replacement of the key is not in the audit log yet")

// KeyReplacement is the record of a replacement of the key.
type KeyReplacement struct {
	// Run names the replacement. A run that continues an unfinished one keeps its id, its time, and its actor.
	Run      string
	Time     time.Time
	Actor    string
	Removed  int64
	Complete bool
	// Current is true when the key id of the record is the key id of the store: the replacement took effect.
	Current bool
	keyID   [sha256.Size]byte
}

func (m KeyReplacement) encode() ([]byte, error) {
	run, err := hex.DecodeString(m.Run)
	switch {
	case err != nil || len(run) != runIDSize:
		return nil, errors.New("the run id is not 16 bytes in hex")
	case m.Actor == "" || len(m.Actor) > MaxActor:
		return nil, fmt.Errorf("the actor has %d bytes; 1 to %d", len(m.Actor), MaxActor)
	}
	b := make([]byte, 0, replacedSize)
	b = append(b, replacedMagic...)
	b = append(b, run...)
	b = binary.BigEndian.AppendUint64(b, uint64(max(m.Time.Unix(), 0)))
	b = binary.BigEndian.AppendUint64(b, uint64(max(m.Removed, 0)))
	done := byte(0)
	if m.Complete {
		done = 1
	}
	b = append(b, done)
	b = append(b, m.keyID[:]...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(m.Actor)))
	b = append(b, m.Actor...)
	return append(b, make([]byte, replacedSize-len(b))...), nil
}

func decodeReplaced(b []byte) (KeyReplacement, error) {
	if len(b) != replacedSize || string(b[:len(replacedMagic)]) != replacedMagic {
		return KeyReplacement{}, ErrReplacedDamaged
	}
	b = b[len(replacedMagic):]
	var m KeyReplacement
	m.Run = hex.EncodeToString(b[:runIDSize])
	b = b[runIDSize:]
	secs, removed, done := binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:16]), b[16]
	copy(m.keyID[:], b[17:17+sha256.Size])
	b = b[17+sha256.Size:]
	n := int(binary.BigEndian.Uint16(b[:2]))
	if secs > math.MaxInt64 || removed > math.MaxInt64 || done > 1 || n == 0 || n > MaxActor {
		return KeyReplacement{}, ErrReplacedDamaged
	}
	actor, pad := b[2:2+n], b[2+n:]
	if !bytes.Equal(pad, make([]byte, len(pad))) {
		return KeyReplacement{}, ErrReplacedDamaged
	}
	m.Time, m.Removed, m.Complete, m.Actor = time.Unix(int64(secs), 0).UTC(), int64(removed), done == 1, string(actor)
	return m, nil
}

// readReplaced reads key-replaced like the key id file. It reports whether the file exists.
func (s *Store) readReplaced() (KeyReplacement, bool, error) {
	b, err := s.readFixed(replacedName, replacedSize)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return KeyReplacement{}, false, nil
	case errors.Is(err, ErrLayout):
		return KeyReplacement{}, false, fmt.Errorf("%w: %w", ErrReplacedDamaged, err)
	case err != nil:
		return KeyReplacement{}, false, err
	}
	m, err := decodeReplaced(b)
	return m, err == nil, err
}

func (s *Store) writeReplaced(m KeyReplacement) error {
	b, err := m.encode()
	if err != nil {
		return err
	}
	return s.writeFixed(replacedName, b)
}

// newRun returns the record of a new run.
func newRun(actor string, now time.Time) KeyReplacement {
	var run [runIDSize]byte
	// crypto/rand.Read never returns an error (https://pkg.go.dev/crypto/rand#Read).
	_, _ = rand.Read(run[:])
	return KeyReplacement{Run: hex.EncodeToString(run[:]), Time: now, Actor: actor}
}

// KeyReplacement returns the record that a replacement of the key left, for the audit log entry of the start, and
// whether there is one. Current tells whether the key of the record is the key of the store.
func (s *Store) KeyReplacement() (KeyReplacement, bool, error) {
	m, found, err := s.readReplaced()
	if err != nil || !found {
		return KeyReplacement{}, false, err
	}
	m.Current = s.key != nil && bytes.Equal(m.keyID[:], keyID(s.key))
	return m, true, nil
}

// DropKeyReplacement removes the record, after its audit log entry is committed.
func (s *Store) DropKeyReplacement() error {
	if err := s.root.Remove(replacedName); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", replacedName, err)
	}
	return syncDir(s.root, ".")
}
