// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/tobias-nawa/mirror/internal/apihttp"
	"github.com/tobias-nawa/mirror/internal/service/admin"
)

// The read routes of users, tokens, and the audit log (decision 0063). Each answer has the shape of its schema in
// api/openapi.yaml and holds no password hash, token value, or hash of a token secret.

func ok(body any) (apihttp.Answer, error) {
	return apihttp.Answer{Status: http.StatusOK, Body: body}, nil
}

func (a *api) listUsers(ctx context.Context, c call) (apihttp.Answer, error) {
	p, err := a.core.ListUsers(ctx, c.who, c.q)
	if err != nil {
		return apihttp.Answer{}, err
	}
	out := userPageDTO{Items: make([]userDTO, 0, len(p.Items)), Next: p.Next}
	for _, u := range p.Items {
		out.Items = append(out.Items, userOf(u))
	}
	return ok(out)
}

func (a *api) getUser(ctx context.Context, c call) (apihttp.Answer, error) {
	u, err := a.core.GetUser(ctx, c.who, c.r.PathValue("id"))
	if err != nil {
		return apihttp.Answer{}, err
	}
	return ok(userOf(u))
}

func (a *api) listTokens(ctx context.Context, c call) (apihttp.Answer, error) {
	p, err := a.core.ListTokens(ctx, c.who, c.q)
	if err != nil {
		return apihttp.Answer{}, err
	}
	out := tokenPageDTO{Items: make([]tokenDTO, 0, len(p.Items)), Next: p.Next}
	for _, t := range p.Items {
		out.Items = append(out.Items, tokenOf(t))
	}
	return ok(out)
}

func (a *api) getToken(ctx context.Context, c call) (apihttp.Answer, error) {
	t, err := a.core.GetToken(ctx, c.who, c.r.PathValue("id"))
	if err != nil {
		return apihttp.Answer{}, err
	}
	return ok(tokenOf(t))
}

func (a *api) listAudit(ctx context.Context, c call) (apihttp.Answer, error) {
	p, err := a.core.ListAudit(ctx, c.who, c.q)
	if err != nil {
		return apihttp.Answer{}, err
	}
	out := auditPageDTO{Items: make([]auditDTO, 0, len(p.Items)), Next: p.Next}
	for _, e := range p.Items {
		out.Items = append(out.Items, auditOf(e))
	}
	return ok(out)
}

func (a *api) getAuditEntry(ctx context.Context, c call) (apihttp.Answer, error) {
	e, err := a.core.AuditEntry(ctx, c.who, c.r.PathValue("node"), c.r.PathValue("seq"))
	if err != nil {
		return apihttp.Answer{}, err
	}
	return ok(auditOf(e))
}

// userDTO is the schema User.
type userDTO struct {
	ID                 int64  `json:"id"`
	Name               string `json:"name"`
	Role               string `json:"role"`
	Kind               string `json:"kind"`
	State              string `json:"state"`
	MustChangePassword bool   `json:"must_change_password"`
	PasswordDisabled   *bool  `json:"password_disabled,omitempty"`
	CreatedAt          string `json:"created_at"`
	Sessions           int    `json:"sessions"`
}

type userPageDTO struct {
	Items []userDTO `json:"items"`
	Next  string    `json:"next_cursor,omitempty"`
}

func userOf(u admin.UserView) userDTO {
	out := userDTO{ID: u.ID, Name: u.Name, Role: u.Role, Kind: u.Kind, State: u.State,
		MustChangePassword: u.MustChangePassword, CreatedAt: apihttp.TimeText(u.CreatedAt), Sessions: u.Sessions}
	// The schema names password_disabled for the accounts with a password in mirror; an OIDC user has none.
	if u.Kind != "oidc" {
		out.PasswordDisabled = &u.PasswordDisabled
	}
	return out
}

// tokenDTO is the schema Token: never the value of the token or the hash of its secret. internal/userapi writes the
// same schema for getMe; the contract test checks both against it.
type tokenDTO struct {
	ID          string      `json:"id"`
	Name        string      `json:"name"`
	Kind        string      `json:"kind"`
	Owner       *userRefDTO `json:"owner,omitempty"`
	Scopes      []string    `json:"scopes"`
	Mirrors     []string    `json:"mirrors,omitempty"`
	CreatedBy   string      `json:"created_by"`
	CreatedAt   string      `json:"created_at"`
	ExpiresAt   string      `json:"expires_at"`
	RevokedAt   string      `json:"revoked_at,omitempty"`
	RotatedFrom string      `json:"rotated_from,omitempty"`
	ReplacedBy  string      `json:"replaced_by,omitempty"`
	GraceUntil  string      `json:"grace_until,omitempty"`
	State       string      `json:"state"`
}

type userRefDTO struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

type tokenPageDTO struct {
	Items []tokenDTO `json:"items"`
	Next  string     `json:"next_cursor,omitempty"`
}

func tokenOf(t admin.TokenView) tokenDTO {
	d := tokenDTO{ID: t.ID, Name: t.Name, Kind: t.Kind, Scopes: t.Scopes, Mirrors: t.Mirrors,
		CreatedBy: t.CreatedBy, CreatedAt: apihttp.TimeText(t.CreatedAt), ExpiresAt: apihttp.TimeText(t.ExpiresAt),
		RevokedAt: apihttp.TimeText(t.RevokedAt), RotatedFrom: t.RotatedFrom, ReplacedBy: t.ReplacedBy,
		GraceUntil: apihttp.TimeText(t.GraceUntil), State: t.State}
	if d.Scopes == nil {
		d.Scopes = []string{}
	}
	if t.Owner != nil {
		d.Owner = &userRefDTO{ID: t.Owner.ID, Name: t.Owner.Name}
	}
	return d
}

// auditDTO is the schema AuditEntry: the line of the export with actor_name and actor_owner.
type auditDTO struct {
	Record     string          `json:"record"`
	ID         int64           `json:"id"`
	Node       string          `json:"node"`
	Seq        int64           `json:"seq"`
	Time       string          `json:"time"`
	Kind       string          `json:"kind"`
	Actor      string          `json:"actor"`
	ActorName  string          `json:"actor_name,omitempty"`
	ActorOwner string          `json:"actor_owner,omitempty"`
	Port       string          `json:"port"`
	Address    string          `json:"address"`
	Mirror     string          `json:"mirror"`
	Package    string          `json:"package"`
	Version    string          `json:"version"`
	File       string          `json:"file"`
	Code       string          `json:"code"`
	WouldBlock string          `json:"would_block"`
	Reason     string          `json:"reason"`
	Details    json.RawMessage `json:"details"`
	Prev       string          `json:"prev_sha256"`
	Hash       string          `json:"sha256"`
}

type auditPageDTO struct {
	Items []auditDTO `json:"items"`
	Next  string     `json:"next_cursor,omitempty"`
}

func auditOf(e admin.AuditView) auditDTO {
	// The time keeps its microseconds, as the line of the export does, so the hash of the entry can be checked.
	d := auditDTO{Record: "entry", ID: e.ID, Node: e.Node, Seq: e.Seq, Time: e.Time.UTC().Format(time.RFC3339Nano),
		Kind:  e.Kind,
		Actor: e.Actor, ActorName: e.ActorName, ActorOwner: e.ActorOwner, Port: e.Port, Address: e.Address,
		Mirror: e.Mirror, Package: e.Package, Version: e.Version, File: e.File, Code: e.Code,
		WouldBlock: e.WouldBlock, Reason: e.Reason, Details: e.Details, Prev: e.Prev, Hash: e.Hash}
	// The database holds a JSON object for every entry; an empty value would not be JSON.
	if len(d.Details) == 0 {
		d.Details = json.RawMessage("{}")
	}
	return d
}
