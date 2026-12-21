// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package mirrors

import (
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// PatchRequest is the body of updateMirror as the client sent it, a merge patch (RFC 7396): Set holds each member
// with a value by its key, and Null the keys whose value the patch removes. Secret is upstream_secret, which is
// never stored.
type PatchRequest struct {
	Set    Keys
	Null   []string
	Secret *string
}

// upstreamKeys are the keys whose change reaches another upstream, or the same one another way: a change of one of
// them gets the test request, as a new mirror does.
var upstreamKeys = []string{"upstream", "upstream_private_host", "upstream_ca_pem", "upstream_plain_http"}

// target is a mirror of the database that a change reads before it runs: its keys and the ETag the client sent.
type target struct {
	name string
	keys Keys
	tag  string
}

// writable reads the mirror name for a change with the If-Match headers ifMatch: a mirror of the database, while
// database.ignore_settings is off, whose keys the database holds.
func (o *Ops) writable(ctx context.Context, name string, ifMatch []string) (target, error) {
	tag, err := service.IfMatch(ifMatch)
	if err != nil {
		return target{}, err
	}
	s, m, err := o.find(name)
	switch {
	case err != nil:
		return target{}, err
	case !m.Database:
		return target{}, errInFile
	case s.Database.IgnoreSettings:
		return target{}, errIgnored
	}
	rows, err := o.api.Store().SettingsUnder(ctx, prefix(name))
	if err != nil {
		return target{}, o.api.ReadFailed("the mirror", err)
	}
	k, err := fromRows(name, rows)
	if err != nil {
		return target{}, o.api.ReadFailed("the mirror", err)
	}
	if configView(s, name, m).ETag != tag {
		return target{}, errChanged
	}
	return target{name: name, keys: k, tag: tag}, nil
}

// current checks again, with the settings cur in force when the change runs, that the mirror of t is still a
// mirror of the database with the ETag the client sent.
func (t target) current(cur *config.Settings) (*config.Mirror, error) {
	m := cur.Mirrors[t.name]
	switch {
	case cur.Database.IgnoreSettings:
		return nil, errIgnored
	case m == nil:
		return nil, errNoMirror
	case !m.Database:
		return nil, errInFile
	case configView(cur, t.name, m).ETag != t.tag:
		return nil, errChanged
	}
	return m, nil
}

// Update changes the keys of a mirror of the database with a merge patch (updateMirror). The type and the name do
// not change. A changed upstream gets the test request. The patch of the API holds no key of the policy table
// (docs/concepts/08-api.md), so mirrors.write is checked before body decodes it; a key of the policy table, as the
// form Edit of the admin web UI sends one, needs policy.write as well. ifMatch are the If-Match
// headers of the request.
func (o *Ops) Update(ctx context.Context, who service.APICaller, name string, ifMatch []string,
	body func(*PatchRequest) error) (ConfigView, error) {
	if err := o.api.Require(who, scopeWrite); err != nil {
		return ConfigView{}, err
	}
	var req PatchRequest
	if err := body(&req); err != nil {
		return ConfigView{}, err
	}
	return o.update(ctx, who, name, ifMatch, req)
}

// UpdatePolicy changes the keys of the policy table of a mirror of the database, as the form Edit policy of the
// admin web UI sends them: keys of the policy table alone need policy.write, which a security admin has, and any
// other key in req needs mirrors.write as well (docs/concepts/05-roles-and-auth.md).
func (o *Ops) UpdatePolicy(ctx context.Context, who service.APICaller, name string, ifMatch []string,
	req PatchRequest) (ConfigView, error) {
	// A caller with neither scope gets forbidden before anything else, also for a patch without keys.
	if err := o.api.Require(who, scopePolicy); err != nil && o.api.Require(who, scopeWrite) != nil {
		return ConfigView{}, err
	}
	return o.update(ctx, who, name, ifMatch, req)
}

// update runs a patch after the check of its scopes.
func (o *Ops) update(ctx context.Context, who service.APICaller, name string, ifMatch []string,
	req PatchRequest) (ConfigView, error) {
	if err := o.patchScopes(who, req); err != nil {
		return ConfigView{}, err
	}
	if err := checkSecret(req.Secret); err != nil {
		return ConfigView{}, err
	}
	if len(req.Set) == 0 && len(req.Null) == 0 {
		return ConfigView{}, service.Invalid("", "the patch has no member; send the keys to change")
	}
	if slices.Contains(req.Null, "upstream") {
		return ConfigView{}, service.Invalid("/upstream", "a mirror has an upstream; send another address")
	}
	if err := checkTexts(req.Set); err != nil {
		return ConfigView{}, err
	}
	t, err := o.writable(ctx, name, ifMatch)
	if err != nil {
		return ConfigView{}, err
	}
	next := patched(t.keys, req)
	if equal(t.keys, next) {
		// A change without a change would write an audit log entry that names none.
		return ConfigView{}, service.Invalid("", "the patch changes nothing: every key already has this value; "+
			"send the keys to change")
	}
	m, err := checked(o.api.Settings(), name, next)
	if err != nil {
		return ConfigView{}, err
	}
	if upstreamChanged(t.keys, next) {
		if err := o.api.CheckMirrorUpstream(ctx, name, m); err != nil {
			return ConfigView{}, err
		}
	}
	var out ConfigView
	err = o.api.ChangeMirrors(ctx, func(cur *config.Settings) (*config.Settings, error) {
		if _, err := t.current(cur); err != nil {
			return nil, err
		}
		m, err := checked(cur, name, next)
		if err != nil {
			return nil, err
		}
		s := withMirrors(cur)
		s.Mirrors[name] = m
		out = configView(s, name, m)
		return s, nil
	}, func() error {
		return o.api.Change(ctx, func(tx *store.Agreed) error {
			return o.store(ctx, tx, who, change{kind: audit.MirrorChange, name: name, old: t.keys, next: next})
		})
	})
	return out, err
}

// patchScopes requires policy.write for a key of the policy table and mirrors.write for any other key, so a patch
// of policy keys alone needs policy.write and a mixed patch needs both (docs/concepts/05-roles-and-auth.md). A key
// counts as a policy key only when it is in policyKeys: any other, such as the whole table, needs mirrors.write.
func (o *Ops) patchScopes(who service.APICaller, req PatchRequest) error {
	policy, other := false, req.Secret != nil
	for _, key := range append(slices.Collect(maps.Keys(req.Set)), req.Null...) {
		if policyKey(key) {
			policy = true
		} else {
			other = true
		}
	}
	if other {
		if err := o.api.Require(who, scopeWrite); err != nil {
			return err
		}
	}
	if policy {
		return o.api.Require(who, scopePolicy)
	}
	return nil
}

// policyKey reports whether key is a key of the policy table of a mirror.
func policyKey(key string) bool {
	leaf, ok := strings.CutPrefix(key, "policy.")
	return ok && slices.Contains(policyKeys, leaf)
}

// patched returns the keys k with the patch req applied: a key of Null removed, and a key of Set put in.
func patched(k Keys, req PatchRequest) Keys {
	out := Keys{}
	for key, v := range k {
		out[key] = v
	}
	for _, key := range req.Null {
		delete(out, key)
	}
	for key, v := range req.Set {
		out[key] = v
	}
	return out
}

// upstreamChanged reports whether a key of upstreamKeys differs between a and b.
func upstreamChanged(a, b Keys) bool {
	for _, key := range upstreamKeys {
		if auditValue(key, a[key]) != auditValue(key, b[key]) {
			return true
		}
	}
	return false
}

// Delete removes a mirror of the database (deleteMirror): its keys leave the database, and it is not served from
// the next request. Its hash records, its audit log entries, and the entries and exemptions of the database on it
// stay; they decide nothing while no mirror has its name. ifMatch are the If-Match headers of the request.
func (o *Ops) Delete(ctx context.Context, who service.APICaller, name string, ifMatch []string) error {
	if err := o.api.Require(who, scopeWrite); err != nil {
		return err
	}
	t, err := o.writable(ctx, name, ifMatch)
	if err != nil {
		return err
	}
	return o.api.ChangeMirrors(ctx, func(cur *config.Settings) (*config.Settings, error) {
		if _, err := t.current(cur); err != nil {
			return nil, err
		}
		s := withMirrors(cur)
		delete(s.Mirrors, name)
		return s, nil
	}, func() error {
		return o.api.Change(ctx, func(tx *store.Agreed) error { return o.remove(ctx, tx, who, t) })
	})
}
