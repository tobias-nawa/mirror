// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/store"
)

// appendParts appends e with AppendParts in one transaction.
func appendParts(l *Log, e Event) error {
	return l.st.WriteAudit(context.Background(), func(w *store.AuditWriter) error {
		return l.AppendParts(context.Background(), w, e)
	})
}

// reloadDetails returns the details of the config.reload entries of l, oldest first.
func reloadDetails(t *testing.T, l *Log) []details {
	t.Helper()
	page, err := l.Query(context.Background(), Filter{Kind: ConfigReload}, Cursor{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []details
	for i := len(page.Entries) - 1; i >= 0; i-- {
		var d details
		if err := json.Unmarshal(page.Entries[i].Details, &d); err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
	return out
}

func reloadEvent(changes ...Change) Event {
	return Event{Time: start, Kind: ConfigReload, Actor: Local("alice", "1000"), Port: LocalSocket,
		Notes: []Note{{Name: "uid", Value: "1000"}}, Changes: changes}
}

func TestAppendParts(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	if err := appendParts(l, reloadEvent(Change{Key: "policy.cooldown", Old: `"3d"`, New: `"7d"`})); err != nil {
		t.Fatal(err)
	}
	got := reloadDetails(t, l)
	if len(got) != 1 || len(got[0].Changes) != 1 || len(got[0].Notes) != 1 {
		t.Fatalf("details = %+v", got)
	}
	// Many changes go into several entries, all at once.
	var many []Change
	for i := range 300 {
		many = append(many, Change{Key: fmt.Sprintf("mirrors.m%03d.upstream", i), Old: "not set",
			New: `"https://registry.example/` + strings.Repeat("x", 60) + `"`})
	}
	if err := appendParts(l, reloadEvent(many...)); err != nil {
		t.Fatal(err)
	}
	got = reloadDetails(t, l)[1:]
	keys := 0
	for i, d := range got {
		keys += len(d.Changes)
		if want := (Note{Name: "part", Value: fmt.Sprintf("%d/%d", i+1, len(got))}); len(got) < 2 ||
			d.Notes[len(d.Notes)-1] != want || d.Notes[0].Name != "uid" {
			t.Errorf("part %d: notes %+v", i, d.Notes)
		}
	}
	if keys != 300 {
		t.Errorf("%d changes in %d entries", keys, len(got))
	}
	// An event without changes is one entry.
	if err := appendParts(l, reloadEvent()); err != nil {
		t.Fatal(err)
	}
	if got := reloadDetails(t, l); got[len(got)-1].Changes != nil || len(got[len(got)-1].Notes) != 1 {
		t.Errorf("details = %+v", got[len(got)-1])
	}
}

func TestAppendPartsRefuses(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	for name, c := range map[string]struct {
		change Change
		want   error
	}{
		"a token in a value": {Change{Key: "policy.reason", New: "mirror_" + "pull_abc"}, ErrSecret},
		"too large":          {Change{Key: "policy.reason", New: strings.Repeat("x", MaxDetails)}, nil},
	} {
		err := appendParts(l, reloadEvent(Change{Key: "policy.cooldown", Old: `"3d"`, New: `"7d"`}, c.change))
		if err == nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := reloadDetails(t, l); len(got) != 0 {
		t.Errorf("a refused event wrote %d entries", len(got))
	}
}
