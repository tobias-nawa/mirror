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

// maxNameCache bounds the names an export keeps; an export with more actors reads names again.
const maxNameCache = 10000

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
		u, err := a.st.UserByName(ctx, x.User)
		if errors.Is(err, store.ErrNotFound) {
			// The detail leaves the name out: it is text of the caller.
			return 0, NewProblem(ProblemInvalidRequest, "no user has this name; mirror user list shows the names")
		}
		if err != nil {
			return 0, a.readFailed("the users", err)
		}
		f.UserAndTokens = u.ID
	}
	w := &exportLines{ctx: ctx, r: a.st, emit: emit, names: map[string][2]string{}, most: maxNameCache}
	n, err := a.log.Export(ctx, f, w)
	switch {
	case w.emitErr != nil:
		return n, w.emitErr
	case w.readErr != nil:
		return n, a.readFailed("the names of users and tokens", w.readErr)
	case err != nil:
		return n, a.exportError(err)
	}
	return n, nil
}

// exportError turns an error of audit.Log.Export into a problem.
func (a *API) exportError(err error) error {
	switch {
	case errors.Is(err, audit.ErrFilter):
		return NewProblem(ProblemInvalidRequest, "a filter is not valid for the audit log; check the values")
	case errors.Is(err, audit.ErrExportTooLarge):
		return NewProblem(ProblemInvalidRequest, fmt.Sprintf("more than %d entries match; export a shorter "+
			"time range", audit.ExportLimit))
	}
	return a.readFailed("the audit log", err)
}

// exportLines cuts the export into its lines and sends each with the name of its actor. A line of an export is a
// whole JSON object and ends with a newline (audit.Log.Export).
type exportLines struct {
	ctx  context.Context
	r    nameReader
	emit func(ExportLine) error
	buf  []byte
	// names holds the name and owner of each user and token actor read so far, at most most of them.
	names map[string][2]string
	most  int
	// emitErr is the error of emit and readErr the error of a name read; the export returns them in place of its
	// write error.
	emitErr, readErr error
}

func (w *exportLines) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			return len(p), nil
		}
		if err := w.send(w.buf[:i]); err != nil {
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
		w.readErr = fmt.Errorf("read a line of the export: %w", err)
		return w.readErr
	}
	name, err := w.name(head.Actor)
	if err != nil {
		w.readErr = err
		return err
	}
	if err := w.emit(ExportLine{Line: line, ActorName: name[0], ActorOwner: name[1]}); err != nil {
		w.emitErr = err
		return err
	}
	return nil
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
	names, err := resolveActors(w.ctx, w.r, []audit.Entry{e})
	if err != nil {
		return [2]string{}, err
	}
	v := names.view(e)
	if len(w.names) >= w.most {
		clear(w.names)
	}
	w.names[actor] = [2]string{v.ActorName, v.ActorOwner}
	return w.names[actor], nil
}
