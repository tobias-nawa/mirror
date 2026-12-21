// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestQuarantine(t *testing.T) {
	s, dir := newStore(t)
	d := mustWrite(t, s, []byte("reported as malware"))
	found, err := s.Quarantine(context.Background(), d)
	if err != nil || found != d {
		t.Fatalf("Quarantine: %v, %v", found, err)
	}
	if _, err := s.Open(context.Background(), d); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Open after Quarantine: %v", err)
	}
	if _, err := os.Stat(diskPath(dir, AreaQuarantine, d)); err != nil {
		t.Fatalf("quarantined file: %v", err)
	}
	// A released version is fetched again and stored next to the quarantined copy; when the release ends, the copy
	// goes to quarantine, where the same file is already.
	mustWrite(t, s, []byte("reported as malware"))
	if _, err := s.Quarantine(context.Background(), d); err != nil {
		t.Fatalf("second Quarantine: %v", err)
	}
	if _, err := os.Stat(diskPath(dir, AreaBlobs, d)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("blob after second Quarantine: %v", err)
	}
	if err := s.DeleteQuarantined(d); err != nil {
		t.Fatalf("DeleteQuarantined: %v", err)
	}
	if err := s.DeleteQuarantined(d); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("second DeleteQuarantined: %v", err)
	}
}

func TestQuarantineDamaged(t *testing.T) {
	s, dir := newStore(t)
	d := mustWrite(t, s, []byte("original"))
	writeFile(t, diskPath(dir, AreaBlobs, d), "damaged")
	found, err := s.Quarantine(context.Background(), d)
	if err != nil || found != sum([]byte("damaged")) {
		t.Fatalf("Quarantine: %v, %v", found, err)
	}
}

func TestQuarantineErrors(t *testing.T) {
	s, _ := newStore(t)
	if _, err := s.Quarantine(context.Background(), sum([]byte("absent"))); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Quarantine(absent): %v", err)
	}
	d := mustWrite(t, s, []byte("content"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Quarantine(ctx, d); !errors.Is(err, context.Canceled) {
		t.Errorf("Quarantine(canceled): %v", err)
	}
}

func TestRemove(t *testing.T) {
	s, dir := newStore(t)
	d := mustWrite(t, s, []byte("evicted"))
	if err := s.Remove(d); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(d); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("second Remove: %v", err)
	}
	if err := s.Remove(Digest{}); !errors.Is(err, ErrInvalidDigest) {
		t.Fatalf("Remove(zero): %v", err)
	}
	if err := os.MkdirAll(diskPath(dir, AreaBlobs, d), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(d); !errors.Is(err, ErrLayout) {
		t.Fatalf("Remove(folder): %v", err)
	}
}

// TestRemoveSkipsAnOpenBlob: a blob with an open File is not removed until the last File of it is closed, and a
// failed Open holds nothing.
func TestRemoveSkipsAnOpenBlob(t *testing.T) {
	s, _ := newStore(t)
	d := mustWrite(t, s, []byte("sent"))
	ctx := context.Background()
	a, err := s.Open(ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Open(ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(d); !errors.Is(err, ErrInUse) {
		t.Fatalf("Remove of an open blob: %v", err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(d); !errors.Is(err, ErrInUse) {
		t.Fatalf("Remove with one File left: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err == nil {
		t.Error("a second Close passed")
	}
	if _, err := s.Open(ctx, sum([]byte("missing"))); err == nil {
		t.Fatal("Open of a missing blob passed")
	}
	if err := s.Remove(d); err != nil {
		t.Fatalf("Remove after the last Close: %v", err)
	}
	if len(s.held) != 0 {
		t.Errorf("holds left: %v", s.held)
	}
}

func TestMoveToQuarantineFails(t *testing.T) {
	s, dir := newStore(t)
	d := mustWrite(t, s, []byte("original"))
	writeFile(t, diskPath(dir, AreaBlobs, d), "tampered")
	found := sum([]byte("tampered"))
	// A file in place of the quarantine folder of found makes the move fail.
	writeFile(t, filepath.Dir(diskPath(dir, AreaQuarantine, found)), "x")
	_, err := s.Open(context.Background(), d)
	var me *MismatchError
	if !errors.As(err, &me) || me.Quarantined || !errors.Is(me.MoveErr, ErrLayout) {
		t.Fatalf("Open: %v", err)
	}
	if !strings.Contains(me.Error(), "move to quarantine failed") {
		t.Errorf("message: %s", me.Error())
	}
}

func TestStoreFolderRemoved(t *testing.T) {
	s, dir := newStore(t)
	for _, d := range []string{dirTmp, dirBlobs} {
		if err := os.RemoveAll(filepath.Join(dir, d)); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := s.Write(bytesReader([]byte("x")), WriteOptions{MaxSize: 1, Expect: sum([]byte("x"))}); err == nil {
		t.Error("Write without tmp/: no error")
	}
	if err := s.Scrub(context.Background(), ScrubOptions{Rate: 1, Visit: func(Finding) error { return nil }}); err == nil {
		t.Error("Scrub without blobs/: no error")
	}
}

func TestInQuarantine(t *testing.T) {
	s, dir := newStore(t)
	d := mustWrite(t, s, []byte("reported"))
	if in, err := s.InQuarantine(d); in || err != nil {
		t.Fatalf("InQuarantine before the move: %v, %v", in, err)
	}
	if _, err := s.Quarantine(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	if in, err := s.InQuarantine(d); !in || err != nil {
		t.Fatalf("InQuarantine after the move: %v, %v", in, err)
	}
	// A folder in place of the file is no file of the layout.
	if err := os.Remove(diskPath(dir, AreaQuarantine, d)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(diskPath(dir, AreaQuarantine, d), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InQuarantine(d); err == nil {
		t.Error("InQuarantine of a folder gave no error")
	}
}
