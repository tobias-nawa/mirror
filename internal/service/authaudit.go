// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/store"
)

// AuthAudit writes the audit log entries of the accounts and tokens of internal/auth, each in the transaction of its
// change (decision 0027). The actor is user:<id>, token:<id>, or local:<name>, with the port and the client address
// of the call; an operator on the host writes through the local socket, with the notes of its origin first.
func AuthAudit(log *audit.Log) auth.Auditor { return authAudit{log: log} }

// AuthAuditWithAlerts is AuthAudit that also raises the alert break-glass-login with the entry of each login as the
// break-glass admin, failed or not, in its transaction (docs/concepts/12-alerts-and-metrics.md).
func AuthAuditWithAlerts(log *audit.Log, al *alerts.Alerts) auth.Auditor {
	return authAudit{log: log, alerts: al}
}

type authAudit struct {
	log    *audit.Log
	alerts *alerts.Alerts
}

func (a authAudit) Record(ctx context.Context, w *store.AuditWriter, r auth.Record) error {
	actor, err := audit.ParseActor(r.Actor.Name())
	if err != nil {
		return fmt.Errorf("write the audit log: %s: %w", r.Kind, err)
	}
	o := r.Actor.Origin()
	port, err := changePort(r.Actor, o)
	if err != nil {
		return fmt.Errorf("write the audit log: %s: %w", r.Kind, err)
	}
	e := audit.Event{Time: r.Time, Kind: audit.Kind(r.Kind), Actor: actor, Port: port, Address: o.Address}
	for _, n := range append(o.Notes, r.Notes...) {
		e.Notes = append(e.Notes, audit.Note{Name: n.Name, Value: n.Value})
	}
	for _, c := range r.Changes {
		e.Changes = append(e.Changes, audit.Change{Key: c.Key, Old: c.Old, New: c.New})
	}
	entry, err := a.log.Append(ctx, w, e)
	if err != nil || a.alerts == nil {
		return err
	}
	if err := a.lastAdmin(ctx, w, r, entry); err != nil {
		return err
	}
	return a.breakGlass(ctx, w, r, entry)
}

// codeLastAdminRemoved is the alert of an OIDC login whose groups took the admin role from the last enabled admin
// (docs/concepts/05-roles-and-auth.md, "The user of an OIDC login"). Its text and subject name no user; the audit
// entry does.
const codeLastAdminRemoved = "last-admin-removed"

// lastAdmin raises last-admin-removed for the user.change entry that carries auth.NoteLastAdmin, in the transaction
// of the change, so the change is not written without its alert.
func (a authAudit) lastAdmin(ctx context.Context, w *store.AuditWriter, r auth.Record, entry audit.Entry) error {
	if (r.Kind != auth.KindUserChange && r.Kind != auth.KindUserDisable) || !slices.Contains(r.Notes, auth.NoteLastAdmin) {
		return nil
	}
	_, err := a.alerts.RaiseIn(ctx, w, alerts.Event{Kind: codeLastAdminRemoved, Entry: &entry})
	return err
}

// breakGlass raises break-glass-login for the entry of a login try as the break-glass admin. Each try on the admin
// port is an alert of its own; the login logs its line within its own limit. The break-glass admin is the cause, so it cannot
// acknowledge the alert of its own login (decision 0051).
func (a authAudit) breakGlass(ctx context.Context, w *store.AuditWriter, r auth.Record, entry audit.Entry) error {
	if r.Kind != auth.KindLogin && r.Kind != auth.KindLoginFail {
		return nil
	}
	var method, user string
	for _, n := range r.Notes {
		switch n.Name {
		case "method":
			method = n.Value
		case "user":
			user = n.Value
		}
	}
	if method != "break-glass" {
		return nil
	}
	if user == "" {
		user = r.Actor.Name()
	}
	cause, _ := audit.ParseActor(user) // a note or actor that does not parse names no cause
	if !alerts.IsPerson(cause) {
		// A failed try can name only the client address, which is no person and causes nothing.
		cause = audit.Actor{}
	}
	_, err := a.alerts.RaiseIn(ctx, w, alerts.Event{Kind: codeBreakGlassLogin,
		Subject: alerts.Subject{Port: string(entry.Port)}, Entry: &entry, Cause: cause})
	return err
}

// changePort returns the port of the entry of a change by by and checks that the origin o names the caller as the
// audit log needs it; otherwise the entry and so the change are refused. A change comes through one of three places:
//   - the local socket: no client address, and the notes pid and exactly one of uid and sid, which the server reads
//     from the kernel (decision 0047, docs/concepts/11-host-operation.md, "What goes to the audit log");
//   - the user port or the admin port, for a person, a token, or the client of a failed login: with the client
//     address;
//   - mirror itself, which ends a session after its time: on the port and with the address of the request that
//     found the session over, or with neither for a sweep.
func changePort(by auth.Actor, o auth.Origin) (audit.Port, error) {
	if by.IsLocal() {
		return audit.LocalSocket, localOrigin(o)
	}
	if by.IsSystem() && o.Port == "" && !o.Address.IsValid() {
		return audit.NoPort, nil
	}
	if !o.Address.IsValid() {
		return "", errors.New("the call names no client address; a change on the user or admin port needs one")
	}
	switch o.Port {
	case auth.UserPort:
		return audit.UserPort, nil
	case auth.AdminPort:
		return audit.AdminPort, nil
	case "":
		return "", errors.New("the call names no port; a person or a token changes accounts on the user or admin port")
	}
	return "", fmt.Errorf("a change of an account or a token cannot come from the %s port", o.Port)
}

// localOrigin checks the origin of a call on the local socket.
func localOrigin(o auth.Origin) error {
	if o.Address.IsValid() || o.Port != "" {
		return errors.New("a call on the local socket has no client address and no port")
	}
	count := map[string]int{}
	for _, n := range o.Notes {
		count[n.Name]++
	}
	if count["pid"] != 1 || count["uid"]+count["sid"] != 1 {
		return errors.New("a call on the local socket names the pid and exactly one of uid and sid of its caller")
	}
	return nil
}
