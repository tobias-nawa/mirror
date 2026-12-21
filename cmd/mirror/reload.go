// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/hostapi"
	"github.com/tobias-nawa/mirror/internal/hostcall"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/mirrors"
	"github.com/tobias-nawa/mirror/internal/store"
)

var _ hostapi.ConfigOps = (*node)(nil)

// maxWarnings bounds the warnings in the answer to a reload; the log of the server has all of them.
const maxWarnings = 100

// authTimeout bounds the end of the sessions of local accounts after a reload turned auth.local_accounts off, which
// runs under the reload lock that a stop waits for. The setting is in force before it starts: a session that is left
// is refused at its next request and ended by the next sweep.
const authTimeout = 5 * time.Second

// ReloadConfig runs `mirror config reload` with the operator of the host as the caller
// (docs/concepts/07-configuration.md, Reload). It reads and checks the config file of the start, and refuses a file
// with a finding, with a changed key that needs a restart, or that stops serving something without confirmed; then
// it builds every part of the new settings and opens the new listeners, writes the audit log entries, and only then
// puts all of it in force. A failure before the entries are written changes nothing.
func (n *node) ReloadConfig(ctx context.Context, by hostcall.Caller, args hostcall.ConfigReloadArgs,
	confirmed bool) (hostapi.Reloaded, *hostcall.Error) {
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
	next, data, taken, err := n.fileSettings(ctx, file)
	if err != nil {
		return hostapi.Reloaded{}, invalid(err.Error() + "\nNothing changed.")
	}
	contents := next.Contents()
	changes := append(config.Diff(n.settings(), next), config.ContentChanges(n.contents, contents)...)
	res := hostapi.Reloaded{Head: hostcall.ConfigReloadHead{File: file, Warnings: warningTexts(next),
		Stops: stopsOf(n.settings(), next)}}
	if restart := restartChanges(changes); len(restart) > 0 {
		res.Changes, res.Head.Stops = restart, nil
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
	if len(res.Head.Stops) > 0 && (!confirmed || !covers(args.Stops, res.Head.Stops)) {
		return hostapi.Reloaded{}, invalid("the reload stops serving something, and the call did not confirm " +
			"it. Answer the question, or pass --yes. Nothing changed.")
	}
	r.contents, r.opened = contents, config.NewlyOpened(n.settings(), next)
	if err := r.open(); err != nil {
		return hostapi.Reloaded{}, invalid(err.Error() + ". Nothing changed; the old listeners stay open.")
	}
	if err := n.recordReload(ctx, reloadRecord{actor, notes, file, changes, r.opened}); err != nil {
		r.abort()
		return hostapi.Reloaded{}, n.unrecorded(err)
	}
	r.commit(ctx)
	n.file = data
	n.dropTaken(ctx, n.audit, taken)
	return res, nil
}

// fileSettings reads and checks the config file as reloadSettings does, adds the settings and the private
// namespaces of the database to it, and then the mirrors of the database. It also returns the bytes of the file and
// the names of the mirrors of the database that the file now defines.
func (n *node) fileSettings(ctx context.Context, file string) (*config.Settings, []byte, []string, error) {
	s, data, err := reloadSettings(file)
	if err != nil {
		return nil, nil, nil, err
	}
	if s, err = n.withStored(ctx, file, data, s); err != nil {
		return nil, nil, nil, err
	}
	s, taken, err := n.withDatabaseMirrors(ctx, s)
	if err != nil {
		return nil, nil, nil, err
	}
	return s, data, taken, nil
}

// reloadSettings opens the config file once by its resolved path, so the file that is checked, put in force, and
// named in the audit log is one file, and runs every check of the start on it.
func reloadSettings(file string) (*config.Settings, []byte, error) {
	data, err := config.ReadFile(file, false, config.MaxFileSize)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: cannot read the config file: %v", file, err)
	}
	s, err := config.Load(file, data)
	if err != nil {
		return nil, nil, err
	}
	if err := s.CheckFiles(true); err != nil {
		return nil, nil, err
	}
	if err := checkMetrics(s); err != nil {
		return nil, nil, err
	}
	return s, data, nil
}

// restartChanges returns the changes of keys that need a restart.
func restartChanges(changes []config.Change) []hostcall.ConfigChange {
	var out []hostcall.ConfigChange
	for _, c := range changes {
		if c.Restart {
			out = append(out, hostcall.ConfigChange{Key: c.Key, Old: c.Old, New: c.New})
		}
	}
	return out
}

// reloadRecord is what the audit log keeps of a reload: the operator, the file, the changes, and the settings that
// it opens.
type reloadRecord struct {
	actor   audit.Actor
	notes   []audit.Note
	file    string
	changes []config.Change
	opened  []config.Opened
}

// recordReload writes the config.reload entry: the file, the number of keys, and each changed key with its old and
// new value (docs/concepts/07-configuration.md, Reload). A value is never a secret: the settings hold only
// references, and a private key or a secret file shows only that its content changed. A reload with many changes
// gets several entries. For each setting that the reload opens, one more config.reload entry carries what a start
// writes into config.start: its mirror, package, version, reason, key, value, owner, and end (decision 0029), and
// raises the alert default-opened. All entries are written together; an error means nothing was written.
func (n *node) recordReload(ctx context.Context, rec reloadRecord) error {
	now := time.Now()
	e := audit.Event{Time: now, Kind: audit.ConfigReload, Actor: rec.actor, Port: audit.LocalSocket,
		Notes: append(slices.Clone(rec.notes), audit.Note{Name: "file", Value: rec.file},
			audit.Note{Name: "keys", Value: strconv.Itoa(len(rec.changes))})}
	for _, c := range rec.changes {
		e.Changes = append(e.Changes, audit.Change{Key: c.Key, Old: c.Old, New: c.New})
	}
	return n.st.WriteAudit(ctx, func(w *store.AuditWriter) error {
		if err := n.audit.AppendParts(ctx, w, e); err != nil {
			return err
		}
		for _, o := range rec.opened {
			oe := audit.Event{Time: now, Kind: audit.ConfigReload, Actor: rec.actor, Port: audit.LocalSocket,
				Mirror: o.Mirror, Package: o.Package, Version: o.Version, Reason: o.Reason,
				Notes: append(slices.Clone(rec.notes), service.OpenedNotes(o)...)}
			entry, err := n.audit.Append(ctx, w, oe)
			if err == nil {
				err = n.raiseOpened(ctx, w, o, entry)
			}
			if err != nil {
				return fmt.Errorf("%s: %w", o.Key, err)
			}
		}
		return nil
	})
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

// upstreams returns the upstream client of every mirror of s, or the clients of the test options, each with its
// fetches recorded for the upstream state.
func (n *node) upstreams(s *config.Settings) (map[string]service.Doer, error) {
	doers := n.opts.upstreams
	if doers == nil {
		var err error
		if doers, err = upstreamClients(s, n.adapters); err != nil {
			return nil, err
		}
	}
	return n.health.wrap(doers), nil
}

var _ service.Applier = (*node)(nil)

// Apply puts a change of the settings or the private namespaces of the database in force without a restart, by the
// steps of a reload (docs/concepts/07-configuration.md, "Which value wins"): under the reload lock it reads the
// stored state, loads the config file of the last start or reload with it, checks the whole, prepares every part,
// and opens the listeners. Then write stores the change with its audit log entry, and only after it committed are
// the new settings in force. A failure before that changes nothing.
func (n *node) Apply(ctx context.Context, stored func(context.Context) (config.Stored, error),
	write func(old, next *config.Settings) error) error {
	n.reloadMu.Lock()
	defer n.reloadMu.Unlock()
	if !n.running {
		return service.NewProblem(service.ProblemUnavailable, "mirror is starting or stopping; nothing changed, "+
			"try again")
	}
	st, err := stored(ctx)
	if err != nil {
		return err
	}
	old := n.settings()
	next, err := config.LoadStored(n.path, n.file, st)
	if err != nil {
		return err
	}
	// The mirrors of the database stay in force, with the change of their rows that st holds.
	if next, err = mirrors.Join(old, next, st.MirrorRows); err != nil {
		return err
	}
	r, err := n.prepareReload(ctx, next)
	if err != nil {
		return &service.Refused{Msg: refusedText(err)}
	}
	r.contents, r.opened = n.contents, config.NewlyOpened(old, next)
	if err := r.open(); err != nil {
		return err
	}
	if err := write(old, next); err != nil {
		r.abort()
		return err
	}
	r.commit(ctx)
	return nil
}

// Hold runs fn with the settings in force under the reload lock, so no reload and no Apply changes them meanwhile.
func (n *node) Hold(ctx context.Context, fn func(s *config.Settings) error) error {
	n.reloadMu.Lock()
	defer n.reloadMu.Unlock()
	if !n.running {
		return service.NewProblem(service.ProblemUnavailable, "mirror is starting or stopping; nothing changed, "+
			"try again")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(n.settings())
}

// refusedText is the message of a check of the reload that refuses the new settings. A message that may hold a
// path or a URL of the host is not passed to the client; the log of the node has it.
func refusedText(err error) string {
	msg := err.Error()
	if strings.ContainsAny(msg, `/\`) {
		return "the new settings cannot be put in force on this node; the log of the node has the details"
	}
	return msg
}

// withStored adds the settings and the private namespaces of the database to the config file data of name, unless
// the file sets database.ignore_settings (see config.LoadStored). s are the settings of the file alone, which it
// returns as they are when the database adds nothing.
func (n *node) withStored(ctx context.Context, name string, data []byte, s *config.Settings) (*config.Settings,
	error) {
	if s.Database.IgnoreSettings {
		return s, nil
	}
	st, err := service.StoredState(ctx, n.st.Settings, n.st.Namespaces)
	if err != nil {
		return nil, err
	}
	if len(st.Settings) == 0 && len(st.Namespaces) == 0 {
		return s, nil
	}
	next, err := config.LoadStored(name, data, st)
	if err != nil && !strings.Contains(err.Error(), "ignore_settings") {
		// The file alone passed its checks, so a setting of the database is the cause.
		return nil, fmt.Errorf("%w\n%s", err, storedHint)
	}
	return next, err
}

// storedHint says how to start when a setting of the database breaks a rule of the config reference.
const storedHint = "A setting of the database causes this. Set the key in the config file, which wins over the " +
	"database, or set database.ignore_settings = true in the config file and remove the setting with " +
	"updateSettings (value null)."
