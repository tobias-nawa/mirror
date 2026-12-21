// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/store"
)

// AuditExport selects the entries of an export of the audit log for the operator of the host (`mirror audit
// export`, docs/concepts/11-host-operation.md, Audit export).
type AuditExport struct {
	Filter audit.Filter
	// User is the name of a user: the entries of the user and of every personal token of the user. Empty selects
	// every actor.
	User string
}

// ExportLine is one line of an export: an entry or a head in the JSON Lines form of internal/audit, and the current
// name of the actor of an entry where one is known. A token is named by its id and name, never by its value.
type ExportLine struct {
	Line []byte
	// ActorName is the name of a user or a token; ActorOwner the name of the owner of a personal token.
	ActorName, ActorOwner string
}

// Seams of an export: tests replace them to reach a failed read, an export over audit.ExportLimit, and a user with
// more tokens than a filter takes, which a test database cannot reach in reasonable time.
var (
	readTokens    = (*store.Store).Tokens
	exportLog     = (*audit.Log).Export
	maxUserActors = store.MaxAuditList
)

// maxNameCache bounds the names an export keeps; an export with more actors reads names again. Tests lower it.
var maxNameCache = 10000

// ExportAudit sends the lines of the export that x selects to emit, the oldest entry first and the heads of the
// nodes last, and returns the number of entries. by needs audit.read. Reading writes no entry. An error of emit ends
// the export and is returned as it is.
func (a *API) ExportAudit(ctx context.Context, by auth.Actor, x AuditExport, emit func(ExportLine) error) (int,
	error) {
	if err := auth.Allow(by, auth.AuditRead, ""); err != nil {
		return 0, NewProblem(ProblemForbidden, "this export needs the scope audit.read")
	}
	f := x.Filter
	if x.User != "" {
		actors, err := a.userActors(ctx, x.User)
		if err != nil {
			return 0, err
		}
		f.Actors = actors
	}
	w := &exportLines{ctx: ctx, a: a, emit: emit, names: map[string][2]string{}}
	n, err := exportLog(a.log, ctx, f, w)
	switch {
	case w.failed != nil:
		return n, w.failed
	case errors.Is(err, audit.ErrFilter):
		return n, NewProblem(ProblemInvalidRequest, "a filter is not valid for the audit log; check the values")
	case errors.Is(err, audit.ErrExportTooLarge):
		return n, NewProblem(ProblemInvalidRequest, fmt.Sprintf("more than %d entries match; export a shorter "+
			"time range", audit.ExportLimit))
	case err != nil:
		return n, a.readFailed("the audit log", err)
	}
	return n, nil
}

// userActors returns the actors of the user with name: the user and the personal tokens of the user.
func (a *API) userActors(ctx context.Context, name string) ([]audit.Actor, error) {
	u, err := a.st.UserByName(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		// The detail leaves the name out: it is text of the caller.
		return nil, NewProblem(ProblemInvalidRequest, "no user has this name; mirror user list shows the names")
	}
	if err != nil {
		return nil, a.readFailed("the users", err)
	}
	tokens, err := readTokens(a.st, ctx)
	if err != nil {
		return nil, a.readFailed("the tokens", err)
	}
	out := []audit.Actor{audit.User(u.ID)}
	for _, t := range tokens {
		if t.OwnerID == u.ID {
			out = append(out, audit.Token(t.ID))
		}
	}
	if len(out) > maxUserActors {
		return nil, NewProblem(ProblemInvalidRequest, fmt.Sprintf("the user has more than %d tokens; filter by "+
			"one token", maxUserActors-1))
	}
	return out, nil
}

// exportLines cuts the export into its lines and sends each with the name of its actor. A line of an export is a
// whole JSON object and ends with a newline (audit.Log.Export).
type exportLines struct {
	ctx  context.Context
	a    *API
	emit func(ExportLine) error
	buf  []byte
	// names holds the name and owner of each user and token actor read so far.
	names map[string][2]string
	// failed is the error of emit or of a name lookup, which the export returns in place of its write error.
	failed error
}

func (w *exportLines) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			return len(p), nil
		}
		if err := w.send(w.buf[:i]); err != nil {
			w.failed = err
			return 0, err
		}
		w.buf = append(w.buf[:0], w.buf[i+1:]...)
	}
}

func (w *exportLines) send(line []byte) error {
	var head struct {
		Actor string `json:"actor"`
	}
	if err := json.Unmarshal(line, &head); err != nil {
		return fmt.Errorf("read a line of the export: %w", err)
	}
	name, err := w.name(head.Actor)
	if err != nil {
		return err
	}
	return w.emit(ExportLine{Line: line, ActorName: name[0], ActorOwner: name[1]})
}

// name returns the name and owner of a user or token actor, read once per export.
func (w *exportLines) name(actor string) ([2]string, error) {
	prefix, _, _ := strings.Cut(actor, ":")
	if prefix != "user" && prefix != "token" {
		return [2]string{}, nil
	}
	if n, ok := w.names[actor]; ok {
		return n, nil
	}
	e := audit.Entry{Actor: actor}
	names, err := w.a.actorNames(w.ctx, []audit.Entry{e})
	if err != nil {
		return [2]string{}, err
	}
	v := names.view(e)
	if len(w.names) >= maxNameCache {
		clear(w.names)
	}
	w.names[actor] = [2]string{v.ActorName, v.ActorOwner}
	return w.names[actor], nil
}
