// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestKeyReplacementRecord: a run records itself, the start reads the record with the new key, a second run waits
// until the record is logged, and a run that stopped half way is continued under its id.
func TestKeyReplacementRecord(t *testing.T) {
	s, dir, _ := newKeyStore(t)
	mustWriteEncrypted(t, s, testPlain(10))
	mustWriteEncrypted(t, s, testPlain(20))
	keyPath := refuseLocked(t, s, dir)
	r, err := OpenKeyReplacer(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	first, err := r.Replace(ctx, keyPath, "local:ops", time.Unix(1000, 0))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled run: %v", err)
	}
	got, err := r.Replace(context.Background(), keyPath, "local:other", time.Unix(2000, 0))
	want := KeyReplacement{Run: first.Run, Time: time.Unix(1000, 0).UTC(), Actor: "local:ops", Removed: 2,
		Complete: true, Current: true, keyID: got.keyID}
	if err != nil || got != want {
		t.Fatalf("continued run: %+v, %v", got, err)
	}
	if _, err := r.Replace(context.Background(), keyPath, "local:ops", time.Now()); !errors.Is(err, ErrReplacementNotLogged) {
		t.Fatalf("a run before the start logged the last: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	wantLoggedOnce(t, dir, keyPath, first.Run, 2)
}

// wantLoggedOnce reads the record as the start does, then drops it as the start does after the audit entry.
func wantLoggedOnce(t *testing.T, dir, keyPath, run string, removed int64) {
	t.Helper()
	s, err := OpenWithKey(dir, mustReadKey(t, keyPath))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	m, found, err := s.KeyReplacement()
	if err != nil || !found || !m.Current || m.Run != run || m.Removed != removed {
		t.Fatalf("KeyReplacement: %+v %v %v", m, found, err)
	}
	if err := s.DropKeyReplacement(); err != nil {
		t.Fatal(err)
	}
	if _, found, err := s.KeyReplacement(); found || err != nil {
		t.Fatalf("after DropKeyReplacement: %v %v", found, err)
	}
	if err := s.DropKeyReplacement(); err != nil {
		t.Fatalf("a second drop: %v", err)
	}
}

// TestKeyReplacementNotCurrent: a record whose key is not the key of the store took no effect.
func TestKeyReplacementNotCurrent(t *testing.T) {
	s, _, _ := newKeyStore(t)
	m := newRun("local:ops", time.Now())
	m.Complete = true
	if err := s.writeReplaced(m); err != nil {
		t.Fatal(err)
	}
	got, found, err := s.KeyReplacement()
	if err != nil || !found || got.Current {
		t.Fatalf("KeyReplacement: %+v %v %v", got, found, err)
	}
}

func TestKeyReplacementDamaged(t *testing.T) {
	good, err := newRun("local:ops", time.Unix(5, 0)).encode()
	if err != nil {
		t.Fatal(err)
	}
	if m, err := decodeReplaced(good); err != nil || m.Actor != "local:ops" || m.Time.Unix() != 5 {
		t.Fatalf("decode: %+v %v", m, err)
	}
	actorAt := len(replacedMagic) + runIDSize + 17 + 32
	cases := []struct {
		name string
		edit func([]byte) []byte
	}{
		{"short", func(b []byte) []byte { return b[:len(b)-1] }},
		{"magic", func(b []byte) []byte { b[0] = 'x'; return b }},
		{"time", func(b []byte) []byte { b[len(replacedMagic)+runIDSize] = 0x80; return b }},
		{"count", func(b []byte) []byte { b[len(replacedMagic)+runIDSize+8] = 0x80; return b }},
		{"complete flag", func(b []byte) []byte { b[len(replacedMagic)+runIDSize+16] = 2; return b }},
		{"no actor", func(b []byte) []byte { b[actorAt], b[actorAt+1] = 0, 0; return b }},
		{"long actor", func(b []byte) []byte { b[actorAt], b[actorAt+1] = 0xff, 0xff; return b }},
		{"padding", func(b []byte) []byte { b[len(b)-1] = 1; return b }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := decodeReplaced(c.edit(slices.Clone(good))); !errors.Is(err, ErrReplacedDamaged) {
				t.Fatalf("decode: %v", err)
			}
		})
	}
	for _, m := range []KeyReplacement{{Run: "xy", Actor: "a"}, {Run: newRun("a", time.Now()).Run},
		{Run: newRun("a", time.Now()).Run, Actor: strings.Repeat("a", MaxActor+1)}} {
		if _, err := m.encode(); err == nil {
			t.Fatalf("encode %+v", m)
		}
	}
}

// TestKeyReplacementFileDamaged: a damaged file stops the read, and so does a folder in its place.
func TestKeyReplacementFileDamaged(t *testing.T) {
	s, dir, _ := newKeyStore(t)
	if err := s.writeFixed(replacedName, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.KeyReplacement(); !errors.Is(err, ErrReplacedDamaged) {
		t.Fatalf("a short file: %v", err)
	}
	b, _ := newRun("local:ops", time.Now()).encode()
	b[0] = 'x'
	if err := s.writeFixed(replacedName, b); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.KeyReplacement(); !errors.Is(err, ErrReplacedDamaged) {
		t.Fatalf("a wrong magic: %v", err)
	}
	if err := s.writeReplaced(KeyReplacement{}); err == nil {
		t.Fatal("writeReplaced wrote a record without a run")
	}
	if err := os.Remove(filepath.Join(dir, replacedName)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, replacedName), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.KeyReplacement(); !errors.Is(err, ErrReplacedDamaged) {
		t.Fatalf("a folder: %v", err)
	}
}

// TestKeyReplacementResumesTheKeyID: a run that stopped after its last record and before the key id leaves a folder
// that the start refuses and a record that the command would wait to be logged. The next run writes the key id, and
// the start then logs the record.
func TestKeyReplacementResumesTheKeyID(t *testing.T) {
	s, dir, _ := newKeyStore(t)
	mustWriteEncrypted(t, s, testPlain(10))
	keyPath := refuseLocked(t, s, dir)
	oldID, err := os.ReadFile(filepath.Join(dir, keyIDName))
	if err != nil {
		t.Fatal(err)
	}
	r, err := OpenKeyReplacer(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	first, err := r.Replace(context.Background(), keyPath, "local:ops", time.Unix(1000, 0))
	if err != nil {
		t.Fatal(err)
	}
	// The crash: the folder still holds the key id of the old key.
	if err := r.s.writeKeyID(oldID); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWithKey(dir, mustReadKey(t, keyPath)); err == nil {
		t.Fatal("the start took a folder with the old key id")
	}
	got, err := r.Replace(context.Background(), keyPath, "local:other", time.Now())
	if err != nil || got.Run != first.Run || !got.Current {
		t.Fatalf("the run after the crash: %+v %v", got, err)
	}
	if _, err := r.Replace(context.Background(), keyPath, "local:ops", time.Now()); !errors.Is(err,
		ErrReplacementNotLogged) {
		t.Fatalf("a run after the key id is written: %v", err)
	}
	// A key file that is not the key of the record is not resumed.
	if err := r.s.writeKeyID(oldID); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), KeyFileName)
	if err := CreateKey(other); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Replace(context.Background(), other, "local:ops", time.Now()); !errors.Is(err,
		ErrReplacementNotLogged) {
		t.Fatalf("another key file: %v", err)
	}
	if err := r.s.writeKeyID(keyID(mustReadKey(t, keyPath))); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	wantLoggedOnce(t, dir, keyPath, first.Run, 1)
}
