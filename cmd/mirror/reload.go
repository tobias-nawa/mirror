// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/hostapi"
	"github.com/tobias-nawa/mirror/internal/hostcall"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

var _ hostapi.ConfigOps = (*node)(nil)

// maxWarnings bounds the warnings in the answer to a reload; the log of the server has all of them.
const maxWarnings = 100

// authTimeout bounds the end of the sessions of local accounts after a reload turned auth.local_accounts off. A
// session that is left is refused at its next request and ended by the next sweep.
const authTimeout = 30 * time.Second

// ReloadConfig runs `mirror config reload` with the operator of the host as the caller
// (docs/concepts/07-configuration.md, Reload). It reads and checks the config file of the start, and refuses a file
// with a finding or with a changed key that needs a restart; then it builds every part of the new settings and
// opens the new listeners, writes the audit log entry, and only then puts all of it in force. A failure before the
// entry is written changes nothing.
func (n *node) ReloadConfig(ctx context.Context, by hostcall.Caller, args hostcall.ConfigReloadArgs) (
	hostapi.Reloaded, *hostcall.Error) {
	actor, notes, cerr := localAuditActor(by)
	if cerr != nil {
		return hostapi.Reloaded{}, cerr
	}
	n.reloadMu.Lock()
	defer n.reloadMu.Unlock()
	if !n.running {
		return hostapi.Reloaded{}, invalid("mirror is starting or stopping. Nothing changed; try again.")
	}
	file := resolvedPath(n.path)
	if args.File != file || file == "" {
		return hostapi.Reloaded{}, invalid(n.otherFile(file, args.File))
	}
	next, err := checkedSettings(n.path)
	if err == nil {
		err = checkMetrics(next)
	}
	if err != nil {
		return hostapi.Reloaded{}, invalid(err.Error() + "\nNothing changed.")
	}
	res := hostapi.Reloaded{Head: hostcall.ConfigReloadHead{File: file, Warnings: warningTexts(next)}}
	changes := config.Diff(n.settings(), next)
	var restart []hostcall.ConfigChange
	for _, c := range changes {
		if c.Restart {
			restart = append(restart, hostcall.ConfigChange{Key: c.Key, Old: c.Old, New: c.New})
		}
	}
	if len(restart) > 0 {
		res.Changes = restart
		return res, &hostcall.Error{Code: hostcall.CodeRestartNeeded, Message: "a key that needs a restart has " +
			"another value. Nothing changed; restart mirror to apply the file."}
	}
	for _, c := range changes {
		res.Changes = append(res.Changes, hostcall.ConfigChange{Key: c.Key, Old: c.Old, New: c.New})
	}
	r, err := n.prepareReload(ctx, next)
	if err != nil {
		return hostapi.Reloaded{}, invalid(err.Error() + ". Nothing changed.")
	}
	if args.Check {
		return res, nil
	}
	if err := r.open(); err != nil {
		return hostapi.Reloaded{}, invalid(err.Error() + ". Nothing changed; the old listeners stay open.")
	}
	if err := n.recordReload(ctx, actor, notes, file, changes); err != nil {
		r.abort()
		return hostapi.Reloaded{}, n.unrecorded(err)
	}
	r.commit(ctx)
	return res, nil
}

// recordReload writes the config.reload entry: the file, the number of keys, and each changed key with its old and
// new value (docs/concepts/07-configuration.md, Reload). A value is never a secret: the settings hold only
// references. A reload with many changes gets several entries, written together. An error means nothing was written.
func (n *node) recordReload(ctx context.Context, actor audit.Actor, notes []audit.Note, file string,
	changes []config.Change) error {
	e := audit.Event{Time: time.Now(), Kind: audit.ConfigReload, Actor: actor, Port: audit.LocalSocket,
		Notes: append(append([]audit.Note(nil), notes...), audit.Note{Name: "file", Value: file},
			audit.Note{Name: "keys", Value: strconv.Itoa(len(changes))})}
	for _, c := range changes {
		e.Changes = append(e.Changes, audit.Change{Key: c.Key, Old: c.Old, New: c.New})
	}
	return n.st.WriteAudit(ctx, func(w *store.AuditWriter) error { return n.audit.AppendParts(ctx, w, e) })
}

// otherFile is the message for a reload with another config file than the one of the start.
func (n *node) otherFile(running, asked string) string {
	sock := "the local socket"
	if n.local != nil {
		sock = n.local.Path()
	}
	if running == "" {
		running = "the built-in defaults"
	}
	return fmt.Sprintf("mirror on %s runs with %s, not %s. Nothing changed.", sock, running, asked)
}

// unrecorded is the answer to a reload whose audit log entry could not be written: nothing changed. A value in the
// form of a token is named; any other cause is a failure of the server, which the log names by category.
func (n *node) unrecorded(err error) *hostcall.Error {
	if errors.Is(err, audit.ErrSecret) {
		return invalid("a changed value has the form of a token of mirror, which the audit log refuses. Remove it " +
			"from the file. Nothing changed.")
	}
	n.log.Error("a call on the local socket failed", "category", "local-socket", "call", hostcall.CallConfigReload,
		"cause", "audit log")
	return &hostcall.Error{Code: hostcall.CodeInternal, Message: "the audit log entry of the reload cannot be " +
		"written. Nothing changed; see the log of the server."}
}

// resolvedPath returns path with symbolic links resolved, or path itself when they cannot be resolved.
func resolvedPath(path string) string {
	if path == "" {
		return ""
	}
	if p, err := filepath.EvalSymlinks(path); err == nil {
		return p
	}
	return path
}

// warningTexts returns the warnings of s for the answer, at most maxWarnings.
func warningTexts(s *config.Settings) []string {
	var out []string
	for _, w := range s.Warnings(time.Now()) {
		if len(out) == maxWarnings {
			out = append(out, "more warnings are in the log of the server")
			break
		}
		out = append(out, w.Error())
	}
	return out
}

// localAuditActor returns the operator of the host as the audit log names it: local:<name>, or local:<id> when the
// name is unknown or breaks the text rules of the audit log, with the id and the process id as the first notes.
func localAuditActor(c hostcall.Caller) (audit.Actor, []audit.Note, *hostcall.Error) {
	if c.ID == "" || (c.IDKind != "uid" && c.IDKind != "sid") {
		return audit.Actor{}, nil, &hostcall.Error{Code: hostcall.CodeCallerUnknown,
			Message: "mirror cannot read the account of the caller, so nothing runs"}
	}
	notes := []audit.Note{{Name: c.IDKind, Value: c.ID}, {Name: "pid", Value: strconv.Itoa(c.PID)}}
	return audit.Local(c.Name, c.ID), notes, nil
}

// authSettings are the keys under [auth] that the accounts read.
func authSettings(a config.Auth) auth.Settings {
	return auth.Settings{LocalAccounts: a.LocalAccounts, TokenExpiry: a.TokenExpiry,
		TokenMaxExpiry: a.TokenMaxExpiry, TokenRotationOverlap: a.TokenRotationOverlap,
		PasswordMinLength: a.PasswordMinLength, MaxSessionAge: a.MaxSessionAge, IdleTimeout: a.IdleTimeout}
}

// upstreams returns the upstream client of every mirror of s, or the clients of the test options.
func (n *node) upstreams(s *config.Settings) (map[string]service.Doer, error) {
	if n.opts.upstreams != nil {
		return n.opts.upstreams, nil
	}
	return upstreamClients(s, n.adapters)
}
