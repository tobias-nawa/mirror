// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/store"
)

// AuthAudit writes the audit log entries of the accounts and tokens of internal/auth, each in the transaction of its
// change (decision 0027). The actor is user:<id>, token:<id>, or local:<name>, with the port and the client address
// of the call; an operator on the host writes through the local socket, with the notes of its origin first.
func AuthAudit(log *audit.Log) auth.Auditor { return authAudit{log: log} }

type authAudit struct {
	log *audit.Log
}

func (a authAudit) Record(ctx context.Context, ag *store.Agreed, r auth.Record) error {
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
	_, err = a.log.Append(ctx, ag.AuditLog(), e)
	return err
}

// changePort returns the port of the entry of a change by by. A change comes through the local socket, the user
// port, or the admin port. A person or a token without one of the two ports is refused, and so the change: the
// entry would not say where the call came from.
func changePort(by auth.Actor, o auth.Origin) (audit.Port, error) {
	if by.IsLocal() {
		if o.Address.IsValid() {
			return "", errors.New("a call on the local socket has no client address")
		}
		return audit.LocalSocket, nil
	}
	switch o.Port {
	case "":
		return "", errors.New("the call names no port; a person or a token changes accounts on the user or admin port")
	case auth.UserPort:
		return audit.UserPort, nil
	case auth.AdminPort:
		return audit.AdminPort, nil
	}
	return "", fmt.Errorf("a change of an account or a token cannot come from the %s port", o.Port)
}
