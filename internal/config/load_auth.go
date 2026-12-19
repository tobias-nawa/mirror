// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"slices"
	"time"
)

var oidcKeys = withPairs([]string{
	"issuer", "client_id", "client_secret", "scopes", "role_claim", "role_map", "private_host", "ca_file",
}, oidcOpeners)

func (l *loader) loadOIDC(root tbl) {
	r, ok := root.sub("oidc")
	if !ok {
		return
	}
	r.keys(oidcKeys...)
	o := &l.s.OIDC
	o.Issuer, _ = r.str("issuer")
	o.ClientID, _ = r.str("client_id")
	if v, ok := r.str("client_secret"); ok {
		ref, msg := parseSecretRef(v)
		if msg != "" {
			r.fail("client_secret", "%s", msg)
		}
		o.ClientSecret = ref
	}
	if v, ok := r.list("scopes"); ok {
		r.scopes(v)
		o.Scopes = v
	}
	if v, ok := r.str("role_claim"); ok {
		if v == "" || hasSpaceOrControl(v) {
			r.fail("role_claim", "must be the name of a claim, without spaces.")
		}
		o.RoleClaim = v
	}
	o.RoleMap = r.roleMap()
	o.PrivateHost, _ = r.str("private_host")
	r.filePath("ca_file", &o.CAFile)
	if o.Issuer == "" && !r.t.Has("issuer") {
		for _, k := range r.t.Keys() {
			r.fail(k, "needs oidc.issuer: OIDC login is off until the issuer is set. Set it, or remove the key.")
		}
		return
	}
	l.oidcRules(r)
	r.opener("private_host", r.t.Has("private_host"), &o.PrivateHostReason, &o.PrivateHostOwner)
}

// scopes checks oidc.scopes: "openid" is required (OpenID Connect Core 1.0, 3.1.2.1), and an entry is one word.
func (r tbl) scopes(v []string) {
	if !slices.Contains(v, "openid") {
		r.fail("scopes", `must contain "openid".`)
	}
	for i, s := range v {
		if s == "" || hasSpaceOrControl(s) || slices.Contains(v[:i], s) {
			r.fail("scopes", "must hold each scope once, as one word without spaces.")
			return
		}
	}
}

// roleMap reads [oidc.role_map]: group name = role. A role that does not exist stops the start.
func (r tbl) roleMap() map[string]string {
	m, ok := r.sub("role_map")
	if !ok {
		return nil
	}
	out := map[string]string{}
	for _, group := range m.t.Keys() {
		role, ok, err := m.t.Text(group)
		if err != nil {
			// The message of Text repeats the key, and a group name is text from the file.
			m.l.add(m.t.Errorf(group, "a role in [oidc.role_map] must be a string such as \"admin\"."))
			continue
		}
		if !ok {
			continue
		}
		m.mark(group)
		if !slices.Contains(roles, role) {
			m.l.add(m.t.Errorf(group, "unknown role in [oidc.role_map]. Use %s.", quoteAll(roles, "or")))
			continue
		}
		out[group] = role
	}
	return out
}

// oidcRules checks the keys that OIDC login needs once the issuer is set.
func (l *loader) oidcRules(r tbl) {
	o := &l.s.OIDC
	u, msg := parseURL(o.Issuer)
	switch {
	case msg != "":
		r.fail("issuer", "%s", msg)
	case u.Scheme != "https":
		r.fail("issuer", "must be an https URL.")
	case o.PrivateHost != "" && o.PrivateHost != u.Hostname():
		r.fail("private_host", "must be the host of issuer, written again exactly, without a port.")
	}
	if o.ClientID == "" {
		r.fail("issuer", "is set and client_id is not. Add the client ID registered at the provider.")
	}
	// An entry with an unknown role was reported already; only a map without entries gets this finding.
	if m, ok, _ := r.t.Table("role_map"); !ok || len(m.Keys()) == 0 {
		r.fail("issuer", "is set and [oidc.role_map] has no entry. Map at least one group to a role.")
	}
	if r.t.Has("ca_file") && o.PrivateHost == "" {
		r.fail("ca_file", "needs private_host, the exact host of issuer. Add it, or remove the key.")
	}
	for _, p := range []struct {
		name string
		w    *WebListener
	}{{"user", &l.s.User}, {"admin", &l.s.Admin}} {
		if p.w.WebUI && p.w.PublicURL == "" {
			r.fail("issuer", "is set and %s.public_url is not, while the %s web UI is on. Set public_url in [%s]: "+
				"the provider sends the browser back to it.", p.name, p.name, p.name)
		}
	}
}

var authKeys = []string{
	"local_accounts", "token_expiry", "token_max_expiry", "token_rotation_overlap", "max_session_age",
	"idle_timeout", "password_min_length",
}

// loadAuth reads [auth]. Every range ends at the default or is stricter, except the expiry of a new token
// (docs/use/config-reference.md, Login and tokens).
func (l *loader) loadAuth(root tbl) {
	r, ok := root.sub("auth")
	if !ok {
		return
	}
	r.keys(authKeys...)
	a := &l.s.Auth
	r.boolean("local_accounts", &a.LocalAccounts)
	r.duration("token_max_expiry", span{min: day, max: 365 * day}, &a.TokenMaxExpiry)
	if r.t.Has("token_expiry") {
		if r.duration("token_expiry", span{min: day}, &a.TokenExpiry) && a.TokenExpiry > a.TokenMaxExpiry {
			r.fail("token_expiry", "must not be longer than auth.token_max_expiry, %q.", formatDuration(a.TokenMaxExpiry))
		}
	} else if a.TokenExpiry > a.TokenMaxExpiry {
		r.fail("token_max_expiry", "is shorter than auth.token_expiry, %q. Set token_expiry too.",
			formatDuration(a.TokenExpiry))
	}
	r.duration("token_rotation_overlap", span{max: 7 * day}, &a.TokenRotationOverlap)
	r.duration("max_session_age", span{min: 15 * time.Minute, max: 12 * time.Hour}, &a.MaxSessionAge)
	r.duration("idle_timeout", span{min: 5 * time.Minute, max: 30 * time.Minute}, &a.IdleTimeout)
	r.integer("password_min_length", 15, 128, &a.PasswordMinLength)
}
