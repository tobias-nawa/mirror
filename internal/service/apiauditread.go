// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/store"
)

// AuditView is an audit log entry as the API shows it: the line of the export, with the name of the actor where one
// is known now (AuditEntry of api/openapi.yaml).
type AuditView struct {
	ID, Seq    int64
	Node       string
	Time       time.Time
	Kind       string
	Actor      string
	ActorName  string
	ActorOwner string
	Port       string
	Address    string
	Mirror     string
	Package    string
	Version    string
	File       string
	Code       string
	WouldBlock string
	Reason     string
	// Details is the JSON object of the changes and notes, as stored.
	Details []byte
	// Prev and Hash are hex.
	Prev, Hash string
}

// AuditListParams are the query parameters of listAuditEntries.
var AuditListParams = []string{"since", "until", "kind", "code", "mirror", "package", "version", "actor",
	"address", "limit", "cursor"}

// The forms of the filters (api/openapi.yaml: ReasonCode, MirrorName, NodeId, and the bounds of PackageName and
// VersionName).
var (
	codePattern   = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
	mirrorPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	nodePattern   = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
)

const (
	maxPackageFilter = 1024
	maxVersionFilter = 256
	maxActorFilter   = 300
	// maxAddressFilter is the longest text form of an IPv6 address with an embedded IPv4 address.
	maxAddressFilter = 45
)

// auditFilter reads the filters of listAuditEntries, and the binding of its cursor.
func auditFilter(q Query) (audit.Filter, string, error) {
	var f audit.Filter
	var err error
	if f.From, err = q.Time("since"); err != nil {
		return f, "", err
	}
	if f.To, err = q.Time("until"); err != nil {
		return f, "", err
	}
	if !f.From.IsZero() && !f.To.IsZero() && !f.From.Before(f.To) {
		return f, "", invalid("until", "until must be after since")
	}
	texts := make([]string, 0, 7)
	for _, p := range []struct {
		name string
		max  int
		re   *regexp.Regexp
		dst  *string
	}{
		{"code", 64, codePattern, &f.Code}, {"mirror", 63, mirrorPattern, &f.Mirror},
		{"package", maxPackageFilter, nil, &f.Package}, {"version", maxVersionFilter, nil, &f.Version},
	} {
		if *p.dst, err = q.Text(p.name, p.max, p.re); err != nil {
			return f, "", err
		}
		texts = append(texts, *p.dst)
	}
	kind, err := q.Text("kind", 64, nil)
	if err != nil {
		return f, "", err
	}
	if f.Kind = audit.Kind(kind); kind != "" && !f.Kind.Known() {
		return f, "", invalid("kind", "the value is not a kind of audit log entry")
	}
	if err := actorAndAddress(q, &f); err != nil {
		return f, "", err
	}
	texts = append(texts, kind, f.Actor.String(), f.Address.String(), f.From.Format(time.RFC3339Nano),
		f.To.Format(time.RFC3339Nano))
	return f, "audit|" + strings.Join(texts, "|"), nil
}

func actorAndAddress(q Query, f *audit.Filter) error {
	actor, err := q.Text("actor", maxActorFilter, nil)
	if err != nil {
		return err
	}
	if actor != "" {
		if f.Actor, err = audit.ParseActor(actor); err != nil {
			return invalid("actor", "the value is not system, user:<id>, token:<id>, local:<user>, or "+
				"address:<address>")
		}
	}
	addr, err := q.Text("address", maxAddressFilter, nil)
	if err != nil {
		return err
	}
	if addr != "" {
		if f.Address, err = netip.ParseAddr(addr); err != nil || f.Address.Zone() != "" {
			return invalid("address", "the value is not an IPv4 or IPv6 address without a zone")
		}
	}
	return nil
}

// ListAudit returns one page of the audit log of this node, the newest first (listAuditEntries). Reading writes no
// entry.
func (a *API) ListAudit(ctx context.Context, who APICaller, q Query) (Page[AuditView], error) {
	if err := a.Require(who, "audit.read"); err != nil {
		return Page[AuditView]{}, err
	}
	f, binding, err := auditFilter(q)
	if err != nil {
		return Page[AuditView]{}, err
	}
	p, err := q.Page(MaxPageSize, binding)
	if err != nil {
		return Page[AuditView]{}, err
	}
	var c audit.Cursor
	if p.After.set {
		// The id of a cursor is the id of the last entry of the page before; ListAudit wrote it.
		if c.Before, err = strconv.ParseInt(p.After.id, 10, 64); err != nil || c.Before < 1 {
			return Page[AuditView]{}, errCursor
		}
	}
	got, err := a.log.Query(ctx, f, c, p.Limit)
	if err != nil {
		return Page[AuditView]{}, a.auditFailed(err)
	}
	names, err := a.actorNames(ctx, got.Entries)
	if err != nil {
		return Page[AuditView]{}, err
	}
	out := Page[AuditView]{Items: make([]AuditView, 0, len(got.Entries))}
	for _, e := range got.Entries {
		out.Items = append(out.Items, names.view(e))
	}
	if got.More && len(got.Entries) > 0 {
		out.Next = encodeCursor(p.binding, "", strconv.FormatInt(got.Entries[len(got.Entries)-1].ID, 10))
	}
	return out, nil
}

// AuditEntry returns one entry, named by its node and its number (getAuditEntry); node and rawSeq are the path
// parameters.
func (a *API) AuditEntry(ctx context.Context, who APICaller, node, rawSeq string) (AuditView, error) {
	if err := a.Require(who, "audit.read"); err != nil {
		return AuditView{}, err
	}
	if !nodePattern.MatchString(node) {
		return AuditView{}, invalid("node", "the id of a node is 1 to 64 characters a to z, 0 to 9, and -")
	}
	seq, err := strconv.ParseInt(rawSeq, 10, 64)
	if err != nil || seq < 1 || strconv.FormatInt(seq, 10) != rawSeq {
		return AuditView{}, invalid("seq", "the number of an entry is a whole number from 1")
	}
	e, err := a.log.Entry(ctx, node, seq)
	if err != nil {
		return AuditView{}, a.readFailed("the audit log entry", err)
	}
	names, err := a.actorNames(ctx, []audit.Entry{e})
	if err != nil {
		return AuditView{}, err
	}
	return names.view(e), nil
}

// auditFailed returns invalid-request for a filter that the audit log refuses, and internal otherwise.
func (a *API) auditFailed(err error) error {
	if errors.Is(err, audit.ErrFilter) {
		return NewProblem(ProblemInvalidRequest, "a filter is not valid for the audit log; check the values")
	}
	return a.readFailed("the audit log", err)
}

// actorNames resolves the actors of entries to names: users by id, tokens by id with the owner of a personal token.
type actorNames struct {
	users  map[int64]string
	tokens map[string]store.TokenName
}

func (a *API) actorNames(ctx context.Context, entries []audit.Entry) (actorNames, error) {
	n, err := resolveActors(ctx, a.st, entries)
	if err != nil {
		return actorNames{}, a.readFailed("the names of users and tokens", err)
	}
	return n, nil
}

// resolveActors reads the names of the users and tokens that entries name, and of the owners of those tokens; no
// other user or token is read.
func resolveActors(ctx context.Context, r nameReader, entries []audit.Entry) (actorNames, error) {
	var users []int64
	var tokens []string
	for _, e := range entries {
		prefix, id, _ := strings.Cut(e.Actor, ":")
		switch prefix {
		case "user":
			if uid, err := strconv.ParseInt(id, 10, 64); err == nil && !slices.Contains(users, uid) {
				users = append(users, uid)
			}
		case "token":
			if !slices.Contains(tokens, id) {
				tokens = append(tokens, id)
			}
		}
	}
	n := actorNames{}
	var err error
	if n.tokens, err = r.TokenNames(ctx, tokens); err != nil {
		return actorNames{}, err
	}
	for _, t := range n.tokens {
		if t.OwnerID != 0 && !slices.Contains(users, t.OwnerID) {
			users = append(users, t.OwnerID)
		}
	}
	if n.users, err = r.UserNames(ctx, users); err != nil {
		return actorNames{}, err
	}
	return n, nil
}

func (n actorNames) view(e audit.Entry) AuditView {
	v := AuditView{ID: e.ID, Seq: e.Seq, Node: e.Node, Time: e.Time, Kind: string(e.Kind), Actor: e.Actor,
		Port: string(e.Port), Address: e.Address, Mirror: e.Mirror, Package: e.Package, Version: e.Version,
		File: e.File, Code: e.Code, WouldBlock: e.WouldBlock, Reason: e.Reason, Details: e.Details,
		Prev: hex.EncodeToString(e.Prev[:]), Hash: hex.EncodeToString(e.Hash[:])}
	prefix, id, _ := strings.Cut(e.Actor, ":")
	switch prefix {
	case "user":
		if uid, err := strconv.ParseInt(id, 10, 64); err == nil {
			v.ActorName = n.users[uid]
		}
	case "token":
		if t, ok := n.tokens[id]; ok {
			v.ActorName = t.Name
			v.ActorOwner = n.users[t.OwnerID]
		}
	}
	return v
}
