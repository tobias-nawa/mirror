// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package gosumdb

import (
	"context"
	"errors"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/note"

	"github.com/tobias-nawa/mirror/internal/store"
)

// faultState is a State whose every call fails with err.
type faultState struct{ err error }

func (s faultState) SumDBLatest(context.Context, string) ([]byte, error) { return nil, s.err }
func (s faultState) SwapSumDBLatest(context.Context, string, []byte, []byte, int64) error {
	return s.err
}
func (s faultState) SumDBCache(context.Context, string) ([]byte, error)  { return nil, s.err }
func (s faultState) PutSumDBCache(context.Context, string, []byte) error { return s.err }

func TestStateErrors(t *testing.T) {
	t.Parallel()
	s := newSetup(t)
	s.f.add(mod, ver, "demo")
	d := s.reader(t, faultState{errors.New("disk failed")}, s.f)
	if _, err := d.Lookup(t.Context(), mod, ver); !errors.Is(err, ErrUnverifiable) {
		t.Fatalf("Lookup = %v, want ErrUnverifiable", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	o := &ops{db: d, ctx: ctx}
	o.WriteCache(testName+"/tile/8/0/000", []byte("x"))
	if got, err := o.ReadCache(testName + "/tile/8/0/000"); err != nil || string(got) != "x" {
		t.Errorf("ReadCache of an answer of this lookup = %q, %v", got, err)
	}
	o.flush()
	if !strings.Contains(s.logs.String(), "cannot be stored") {
		t.Errorf("log %q misses the failed write", s.logs.String())
	}
	cancel()
	before := s.logs.String()
	o.flush()
	if s.logs.String() != before {
		t.Errorf("a write that failed with the request logged: %q", s.logs.String())
	}
	o.ctx = t.Context()
	d.state = faultState{store.ErrConflict}
	if err := o.WriteConfig(testName+"/latest", nil, s.f.treeNote(1)); !errors.Is(err, sumdb.ErrWriteConflict) {
		t.Errorf("WriteConfig with a conflict = %v, want ErrWriteConflict", err)
	}
}

func TestOpsRefuse(t *testing.T) {
	t.Parallel()
	s := newSetup(t)
	s.f.add(mod, ver, "demo")
	d := s.reader(t, newStore(t), s.f)
	o := &ops{db: d, ctx: t.Context()}
	if _, err := o.ReadConfig("other"); err == nil {
		t.Error("ReadConfig read an unknown file")
	}
	if err := o.WriteConfig("other", nil, s.f.treeNote(1)); err == nil {
		t.Error("WriteConfig wrote an unknown file")
	}
	if err := o.WriteConfig(testName+"/latest", nil, []byte("not a note\n")); err == nil {
		t.Error("WriteConfig stored a tree head that is not a note")
	}
	broken := newFakeDB(t, s.ed)
	broken.add(mod, ver, "x")
	text := strings.Replace(string(broken.treeNote(1)), "go.sum database tree", "other tree", 1)
	if err := o.WriteConfig(testName+"/latest", nil, []byte(text)); err == nil {
		t.Error("WriteConfig stored a tree head with a broken signature")
	}
	notATree, err := note.Sign(&note.Note{Text: "not a tree\n"}, s.ed.signer)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.WriteConfig(testName+"/latest", nil, notATree); err == nil {
		t.Error("WriteConfig stored a signed note that is not a tree head")
	}
	o.Log("a message from the database")
	d.url = "http://%zz"
	if _, err := o.ReadRemote("/lookup/x@v1.0.0"); err == nil {
		t.Error("ReadRemote sent a request to a broken URL")
	}
}
