// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"errors"
	"net/url"
	"strconv"
	"strings"

	"github.com/tobias-nawa/mirror/internal/safetext"
)

// The keys that open a strict default, per table (decisions 0029, 0044, and 0045), taken from the openings of each
// table, so that the loader asks a reason and an owner for exactly the keys that Opened reports. Each has its own
// <key>_reason and <key>_owner next to it, required while the key opens the default and refused otherwise
// (docs/use/config-reference.md, Settings that open a strict default). upstream_ca_file and oidc.ca_file have no
// pair: the pair of their host key counts.
var (
	policyOpeners = openingKeys((&Policy{}).openings())
	mirrorOpeners = openingKeys((&Mirror{}).openings())
	oidcOpeners   = openingKeys((&OIDC{}).openings())
)

// pairSuffixes are the endings of the two keys next to a key that opens a strict default.
var pairSuffixes = []string{"_reason", "_owner"}

// withPairs returns keys with the reason key and the owner key of each opener appended.
func withPairs(keys, openers []string) []string {
	out := append([]string(nil), keys...)
	for _, k := range openers {
		for _, suffix := range pairSuffixes {
			out = append(out, k+suffix)
		}
	}
	return out
}

// pairBase returns the opener that key is the reason key or the owner key of, or key itself.
func pairBase(key string) string {
	for _, suffix := range pairSuffixes {
		if base, ok := strings.CutSuffix(key, suffix); ok && isOpener(base) {
			return base
		}
	}
	return key
}

func isOpener(key string) bool {
	for _, list := range [][]string{policyOpeners, mirrorOpeners, oidcOpeners} {
		for _, k := range list {
			if k == key {
				return true
			}
		}
	}
	return false
}

// opener reads the reason and the owner of o.key into their fields. Without both texts the finding is at the key:
// a default that is open must say why, and who answers for it. A text for a key that opens nothing is refused, so no
// text in the file describes a setting that is not in force. The texts go into the audit log at every start, so a
// text that the audit log refuses is refused here, at its line.
func (r tbl) opener(o opening) {
	missing := false
	for i, dst := range []*string{o.reason, o.owner} {
		k := o.key + pairSuffixes[i]
		v, set := "", r.t.Has(k)
		if set {
			v, set = r.str(k)
			if !set {
				continue // the wrong type, reported by str
			}
		}
		switch {
		case o.open && !set:
			missing = true
		case o.open && strings.TrimSpace(v) == "":
			r.fail(k, "must not be empty.")
		case !o.open && set:
			r.fail(k, "is set and %s does not open its default. Remove the key.", o.key)
		default:
			r.auditText(k, v)
			*dst = v
		}
	}
	if missing {
		r.fail(o.key, "opens a strict default without %s_reason and %s_owner. Add both keys: why the default is "+
			"open, and who answers for it.", o.key, o.key)
	}
}

// auditText reports the key k when its text v is one that the audit log refuses (safetext.Check).
func (r tbl) auditText(k, v string) {
	const where = " The text goes into the audit log."
	err := safetext.Check(v, safetext.MaxReason)
	switch {
	case err == nil:
	case errors.Is(err, safetext.ErrTooLong):
		r.fail(k, "has %d bytes; at most %d."+where, len(v), safetext.MaxReason)
	case errors.Is(err, safetext.ErrToken):
		r.fail(k, "holds text in the form of a token of mirror. Remove it."+where)
	default:
		r.fail(k, "has a tab, a line separator, or an invisible character that changes how text shows. Remove it."+
			where)
	}
}

// RepositoryURL returns the address of the repository port as package clients reach it: repository.public_url, or
// without it the first name of tls.names with repository.port, over https unless repository.tls is "off"
// (docs/concepts/07-configuration.md, The CA of mirror).
func (s *Settings) RepositoryURL() string {
	if s.Repository.PublicURL != "" {
		return s.Repository.PublicURL
	}
	if len(s.TLS.Names) == 0 {
		return ""
	}
	host := s.TLS.Names[0]
	if strings.Contains(host, ":") {
		host = "[" + host + "]" // an IPv6 address in a URL (RFC 3986, section 3.2.2)
	}
	u := url.URL{Scheme: "https", Host: host + ":" + strconv.Itoa(s.Repository.Port)}
	if s.Repository.TLS == TLSOff {
		u.Scheme = "http"
	}
	return u.String()
}
