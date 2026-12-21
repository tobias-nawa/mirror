// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package exemptions

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/store"
)

// The states of a request in the API: the states of the database, and closed for an open request whose block
// ended without a decision (ExemptionRequestState of api/openapi.yaml).
const (
	StateOpen      = store.RequestOpen
	StateApproved  = store.RequestApproved
	StateRejected  = store.RequestRejected
	StateWithdrawn = store.RequestWithdrawn
	StateClosed    = "closed"
)

// The states and sources of an exemption.
const (
	StateActive    = "active"
	StateExpired   = "expired"
	SourceFile     = "file"
	SourceDatabase = "database"
)

// RequestView is a request as the API shows it, member by member (ExemptionRequest of api/openapi.yaml). The routes
// write it as it is, so its ETag is the sha256 of the answer without etag (docs/concepts/08-api.md, "Changes").
type RequestView struct {
	ID              string `json:"id"`
	Mirror          string `json:"mirror"`
	Package         string `json:"package"`
	Version         string `json:"version"`
	Reason          string `json:"reason"`
	Requester       string `json:"requester"`
	State           string `json:"state"`
	BlockCode       string `json:"block_code"`
	CreatedAt       string `json:"created_at"`
	DecidedBy       string `json:"decided_by,omitempty"`
	DecidedAt       string `json:"decided_at,omitempty"`
	RejectionReason string `json:"rejection_reason,omitempty"`
	ExemptionID     string `json:"exemption_id,omitempty"`
	ETag            string `json:"etag,omitempty"`
}

// ExemptionView is an exemption as the API shows it (Exemption of api/openapi.yaml). An exemption of the config file
// has no request, no requester, and no approval: the review of the file change is the approval.
type ExemptionView struct {
	ID          string `json:"id"`
	Mirror      string `json:"mirror"`
	Package     string `json:"package"`
	Version     string `json:"version"`
	Owner       string `json:"owner"`
	Reason      string `json:"reason"`
	Expires     string `json:"expires"`
	State       string `json:"state"`
	Source      string `json:"source"`
	RequestID   string `json:"request_id,omitempty"`
	RequestedBy string `json:"requested_by,omitempty"`
	ApprovedBy  string `json:"approved_by,omitempty"`
	ApprovedAt  string `json:"approved_at,omitempty"`
	ETag        string `json:"etag,omitempty"`

	// The fields below are not part of the answer: what a list filters and sorts by.
	expires, approved time.Time
}

// timeText is a time as the API writes it: RFC 3339 in UTC with the precision the database keeps, empty for the
// zero time. The ETag is the hash of the answer (docs/concepts/08-api.md), so a time cut to seconds would give two
// expiries within one second the same ETag, and an If-Match read before a shorten would still match after it.
func timeText(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// etag is the strong entity tag of an answer whose etag member is empty: the first 32 hex digits of the sha256 of
// its JSON, quoted.
func etag(v any) string {
	// A struct of strings always marshals.
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}

// requestState is the state of r at now: an open request whose cooldown ended is closed.
func requestState(r store.ExemptionRequest, now time.Time) string {
	if r.State == store.RequestOpen && !r.BlockUntil.IsZero() && !now.Before(r.BlockUntil) {
		return StateClosed
	}
	return r.State
}

// requestView is r as the API shows it at now; names holds the name of every user by id.
func requestView(r store.ExemptionRequest, names map[int64]string, now time.Time) RequestView {
	v := RequestView{ID: strconv.FormatInt(r.ID, 10), Mirror: r.Mirror, Package: r.Package, Version: r.Version,
		Reason: r.Reason, Requester: names[r.RequesterID], State: requestState(r, now), BlockCode: r.BlockCode,
		CreatedAt: timeText(r.CreatedAt), DecidedAt: timeText(r.DecidedAt), RejectionReason: r.RejectionReason}
	if id, ok := userID(r.DecidedBy); ok {
		v.DecidedBy = names[id]
	}
	if r.ExemptionID != 0 {
		v.ExemptionID = strconv.FormatInt(r.ExemptionID, 10)
	}
	v.ETag = etag(v)
	return v
}

// userID reads the id of an actor user:<id>.
func userID(actor string) (int64, bool) {
	if len(actor) < 6 || actor[:5] != "user:" {
		return 0, false
	}
	id, err := strconv.ParseInt(actor[5:], 10, 64)
	return id, err == nil
}

// expiring is the state of an exemption that ends at expires.
func expiring(expires, now time.Time) string {
	if now.Before(expires) {
		return StateActive
	}
	return StateExpired
}

// exemptionView is e of the database as the API shows it at now.
func exemptionView(e store.Exemption, now time.Time) ExemptionView {
	v := ExemptionView{ID: strconv.FormatInt(e.ID, 10), Mirror: e.Mirror, Package: e.Package, Version: e.Version,
		Owner: e.Owner, Reason: e.Reason, Expires: timeText(e.Expires), State: expiring(e.Expires, now),
		Source: SourceDatabase, RequestedBy: e.RequestedBy, ApprovedBy: e.ApprovedBy,
		ApprovedAt: timeText(e.ApprovedAt), expires: e.Expires, approved: e.ApprovedAt}
	if e.RequestID != 0 {
		v.RequestID = strconv.FormatInt(e.RequestID, 10)
	}
	v.ETag = etag(v)
	return v
}

// fileExemption is an exemption of the config file with the key it shares with the database.
type fileExemption struct {
	view ExemptionView
	key  string
}

// fromFile returns the exemptions of the config file at now. The name is shown normalized by the rules of the type
// of its mirror, as the policy compares it, so a filter by name finds the entries of the file and the database
// alike; the id derives from the key, the same on every read.
func fromFile(s *config.Settings, now time.Time) []fileExemption {
	out := make([]fileExemption, 0, len(s.Exemptions))
	for _, x := range s.Exemptions {
		pkg, vk := x.Package, x.Version
		if mc := s.Mirrors[x.Mirror]; mc != nil {
			if n, k, err := normalize(mc.Type, x.Package, x.Version); err == nil {
				pkg, vk = n, k
			}
		}
		key := keyOf(x.Mirror, pkg, vk)
		sum := sha256.Sum256([]byte(key))
		v := ExemptionView{ID: "f" + hex.EncodeToString(sum[:8]), Mirror: x.Mirror, Package: pkg, Version: x.Version,
			Owner: x.Owner, Reason: x.Reason, Expires: timeText(x.Expires), State: expiring(x.Expires, now),
			Source: SourceFile, expires: x.Expires}
		v.ETag = etag(v)
		out = append(out, fileExemption{view: v, key: key})
	}
	return out
}

// keyOf is the key of an exemption: its mirror, its name in normal form, and its version as its exact key.
func keyOf(mirror, pkg, version string) string { return mirror + "\x00" + pkg + "\x00" + version }

// InForce returns the id and the expiry of the exemption that is in force at now for the version of pkg on the
// mirror: one of the config file first, then one of rows, the exemptions of the database, unless
// database.ignore_settings leaves them out. The name and the version are compared as the policy compares them.
func InForce(s *config.Settings, rows []store.Exemption, mirror, pkg, version string, now time.Time) (string,
	time.Time, bool) {
	mc := s.Mirrors[mirror]
	if mc == nil {
		return "", time.Time{}, false
	}
	n, k, err := normalize(mc.Type, pkg, version)
	if err != nil {
		return "", time.Time{}, false
	}
	key := keyOf(mirror, n, k)
	for _, f := range fromFile(s, now) {
		if f.key == key && f.view.State == StateActive {
			return f.view.ID, f.view.expires, true
		}
	}
	if s.Database.IgnoreSettings {
		return "", time.Time{}, false
	}
	for _, e := range rows {
		if e.Mirror != mirror || e.Type != mc.Type || !now.Before(e.Expires) {
			continue
		}
		if en, ek, err := normalize(e.Type, e.Package, e.Version); err == nil && keyOf(mirror, en, ek) == key {
			return strconv.FormatInt(e.ID, 10), e.Expires, true
		}
	}
	return "", time.Time{}, false
}
