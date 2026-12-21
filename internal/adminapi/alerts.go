// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminapi

import (
	"context"

	"github.com/tobias-nawa/mirror/internal/apihttp"
	"github.com/tobias-nawa/mirror/internal/service/admin"
)

// The read routes of the alerts. No route acknowledges an alert: a person does, in the admin web UI or on the local
// socket (decision 0051). An answer never holds who acknowledged or the note.

func (a *api) listAlerts(ctx context.Context, c call) (apihttp.Answer, error) {
	p, err := a.core.ListAlerts(ctx, c.who, c.q)
	if err != nil {
		return apihttp.Answer{}, err
	}
	out := alertPageDTO{Items: make([]alertDTO, 0, len(p.Items)), Next: p.Next}
	for _, v := range p.Items {
		out.Items = append(out.Items, alertOf(v))
	}
	return ok(out)
}

func (a *api) getAlert(ctx context.Context, c call) (apihttp.Answer, error) {
	v, err := a.core.GetAlert(ctx, c.who, c.r.PathValue("id"))
	if err != nil {
		return apihttp.Answer{}, err
	}
	return ok(alertOf(v))
}

// alertDTO is the schema Alert.
type alertDTO struct {
	ID         string             `json:"id"`
	Kind       string             `json:"kind"`
	Severity   string             `json:"severity"`
	Scope      string             `json:"scope"`
	State      string             `json:"state"`
	Node       string             `json:"node"`
	NeedsAck   bool               `json:"needs_ack"`
	Count      int64              `json:"count"`
	RaisedAt   string             `json:"raised_at"`
	LastSeenAt string             `json:"last_seen_at"`
	EndedAt    string             `json:"ended_at,omitempty"`
	AuditEntry *auditRefDTO       `json:"audit_entry,omitempty"`
	Subject    admin.AlertSubject `json:"subject"`
	Message    string             `json:"message"`
}

// auditRefDTO is the schema AuditRef.
type auditRefDTO struct {
	Node string `json:"node"`
	Seq  int64  `json:"seq"`
}

type alertPageDTO struct {
	Items []alertDTO `json:"items"`
	Next  string     `json:"next_cursor,omitempty"`
}

func alertOf(v admin.AlertView) alertDTO {
	d := alertDTO{ID: v.ID, Kind: v.Kind, Severity: string(v.Severity), Scope: string(v.Scope), State: v.State,
		Node: v.Node, NeedsAck: v.NeedsAck, Count: v.Count, RaisedAt: apihttp.TimeText(v.RaisedAt),
		LastSeenAt: apihttp.TimeText(v.LastSeenAt), Subject: v.Subject, Message: v.Message}
	if !v.EndedAt.IsZero() {
		d.EndedAt = apihttp.TimeText(v.EndedAt)
	}
	if v.EntryNode != "" {
		d.AuditEntry = &auditRefDTO{Node: v.EntryNode, Seq: v.EntrySeq}
	}
	return d
}
