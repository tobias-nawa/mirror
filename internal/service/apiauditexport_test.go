// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/store"
)

// exportAll runs ExportAudit with x and returns the lines, or the error.
func exportAll(t *testing.T, a *API, by auth.Actor, x AuditExport) ([]ExportLine, error) {
	t.Helper()
	var out []ExportLine
	n, err := a.ExportAudit(context.Background(), by, x, func(l ExportLine) error {
		out = append(out, ExportLine{Line: bytes.Clone(l.Line), ActorName: l.ActorName, ActorOwner: l.ActorOwner})
		return nil
	})
	if err == nil && n != len(out)-1 {
		t.Errorf("ExportAudit counted %d entries for %d lines with one head", n, len(out))
	}
	return out, err
}

func TestExportAudit(t *testing.T) {
	t.Parallel()
	x := newAccountsTest(t)
	ctx := context.Background()
	err := x.st.WriteAudit(ctx, func(w *store.AuditWriter) error {
		_, err := x.api.log.Append(ctx, w, audit.Event{Time: time.Now(), Kind: audit.PackageServe,
			Actor: audit.Token(x.personal),
			Port:  audit.RepositoryPort, Address: netip.MustParseAddr("192.0.2.9"), Mirror: "npm", Package: "a",
			Version: "1.0.0", File: "a-1.0.0.tgz", Code: "ok"})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	root := operator("root")
	for _, c := range []struct {
		name string
		x    AuditExport
		want int
	}{
		{"all", AuditExport{}, 6},
		{"a user and the tokens of the user", AuditExport{User: "alice"}, 2},
		{"pulls", AuditExport{Filter: audit.Filter{Kinds: audit.PullKinds()}}, 1},
		{"a user who did nothing", AuditExport{User: "carol"}, 0},
	} {
		lines, err := exportAll(t, x.api, root, c.x)
		if err != nil || len(lines) != c.want+1 || !bytes.Contains(lines[len(lines)-1].Line, []byte(`"head"`)) {
			t.Errorf("%s: %d lines, %v", c.name, len(lines), err)
		}
	}
	lines, _ := exportAll(t, x.api, root, AuditExport{User: "alice"})
	if l := lines[1]; l.ActorName != "laptop" || l.ActorOwner != "alice" || lines[0].ActorName != "alice" {
		t.Errorf("names: %+v", lines)
	}
}

func TestExportAuditRefuses(t *testing.T) {
	t.Parallel()
	x := newAccountsTest(t)
	for _, c := range []struct {
		name string
		by   auth.Actor
		x    AuditExport
		want string
	}{
		{"no audit.read", x.wrongScope(t).actor, AuditExport{}, ProblemForbidden},
		{"unknown user", operator("root"), AuditExport{User: "nobody"}, ProblemInvalidRequest},
		{"a version pattern", operator("root"), AuditExport{Filter: audit.Filter{Version: "1.*"}},
			ProblemInvalidRequest},
	} {
		if _, err := exportAll(t, x.api, c.by, c.x); codeOf(err) != c.want {
			t.Errorf("%s: %v, want %s", c.name, err, c.want)
		}
	}
	stop := errors.New("the client left")
	if _, err := x.api.ExportAudit(context.Background(), operator("root"), AuditExport{}, func(ExportLine) error {
		return stop
	}); !errors.Is(err, stop) {
		t.Errorf("an error of emit: %v", err)
	}
	// A name read that fails after the first line ends the export.
	if _, err := x.api.ExportAudit(context.Background(), operator("root"), AuditExport{}, func(ExportLine) error {
		return x.st.Close()
	}); codeOf(err) != ProblemInternal {
		t.Errorf("names on a closed database: %v", err)
	}
	for _, u := range []string{"", "alice"} {
		if _, err := exportAll(t, x.api, operator("root"), AuditExport{User: u}); codeOf(err) != ProblemInternal {
			t.Errorf("user %q on a closed database: %v", u, err)
		}
	}
}

// TestExportError: an export over the limit and a filter that the audit log refuses are the fault of the request; any
// other error is internal.
func TestExportError(t *testing.T) {
	t.Parallel()
	x := newAccountsTest(t)
	for _, c := range []struct {
		err  error
		code string
		text string
	}{
		{fmt.Errorf("%w: more than 3 entries match", audit.ErrExportTooLarge), ProblemInvalidRequest,
			"export a shorter time range"},
		{fmt.Errorf("%w: the address has a zone", audit.ErrFilter), ProblemInvalidRequest, "a filter is not valid"},
		{errors.New("disk"), ProblemInternal, "cannot read the audit log"},
	} {
		if err := x.api.exportError(c.err); codeOf(err) != c.code || !strings.Contains(err.Error(), c.text) {
			t.Errorf("%v: %v, want %s", c.err, err, c.code)
		}
	}
}

// TestExportLinesNames: each actor is read once while the cache holds it, a full cache is cleared and read again, a
// failed read ends the export, and a line that is no JSON is refused.
func TestExportLinesNames(t *testing.T) {
	t.Parallel()
	r := &recordNames{users: map[int64]string{1: "alice"},
		tokens: map[string]store.TokenName{"t1": {Name: "ci", OwnerID: 1}}}
	var got []ExportLine
	w := &exportLines{ctx: context.Background(), r: r, names: map[string][2]string{}, most: 1,
		emit: func(l ExportLine) error { got = append(got, l); return nil }}
	lines := `{"actor":"token:t1"}` + "\n" + `{"actor":"token:t1"}` + "\n" + `{"actor":"user:1"}` + "\n" +
		`{"actor":"local:root"}` + "\n" + `{"actor":"token:t1"}` + "\n"
	if _, err := w.Write([]byte(lines)); err != nil {
		t.Fatal(err)
	}
	if len(got) != 5 || got[0].ActorName != "ci" || got[0].ActorOwner != "alice" || got[2].ActorName != "alice" ||
		got[3].ActorName != "" || got[4].ActorName != "ci" {
		t.Errorf("lines %+v", got)
	}
	// t1, then user 1 clears the cache of one, so t1 is read a second time.
	if len(r.askedTokens) != 3 || fmt.Sprint(r.askedTokens[2]) != "[t1]" {
		t.Errorf("asked tokens %v", r.askedTokens)
	}
	r.fail = true
	if _, err := w.Write([]byte(`{"actor":"user:2"}` + "\n")); err == nil || w.readErr == nil || w.emitErr != nil {
		t.Errorf("a failed read: %v, read %v, emit %v", err, w.readErr, w.emitErr)
	}
	w.readErr = nil
	if _, err := w.Write([]byte("not json\n")); err == nil || w.readErr == nil {
		t.Errorf("a line that is no JSON: %v", err)
	}
}

// TestExportAuditUserWithManyTokens: the filter of a user reads the tokens of the user in the query, so a user with
// more tokens than a list of arguments takes is exported whole.
func TestExportAuditUserWithManyTokens(t *testing.T) {
	t.Parallel()
	x := newAccountsTest(t)
	ctx := context.Background()
	const many = store.MaxAuditList + 1
	err := x.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		for i := range many {
			id := fmt.Sprintf("%016x", i+1)
			tk := store.Token{ID: id, Kind: "pull", Name: "box", OwnerID: x.admin.ID, CreatedBy: "local:root",
				CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), Scopes: []string{"pull"},
				SecretSHA256: sha256.Sum256([]byte(id))}
			if err := a.CreateToken(ctx, tk); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	err = x.st.WriteAudit(ctx, func(w *store.AuditWriter) error {
		_, err := x.api.log.Append(ctx, w, audit.Event{Time: time.Now(), Kind: audit.PackageServe,
			Actor: audit.Token(fmt.Sprintf("%016x", many)), Port: audit.RepositoryPort,
			Address: netip.MustParseAddr("192.0.2.9"), Mirror: "npm", Package: "a", Version: "1.0.0",
			File: "a-1.0.0.tgz", Code: "ok"})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	lines, err := exportAll(t, x.api, operator("root"), AuditExport{User: "alice",
		Filter: audit.Filter{Kinds: audit.PullKinds()}})
	if err != nil || len(lines) != 2 || lines[0].ActorOwner != "alice" {
		t.Errorf("%d lines, %v", len(lines), err)
	}
}
