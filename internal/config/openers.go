// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"net/url"
	"strconv"
	"strings"
)

// The keys that open a strict default, per table (decisions 0029, 0044, and 0045). Each has its own <key>_reason and
// <key>_owner next to it, required while the key opens the default and refused otherwise
// (docs/use/config-reference.md, Settings that open a strict default). upstream_ca_file and oidc.ca_file have no
// pair: the pair of their host key counts.
var (
	policyOpeners = []string{
		"dry_run_until", "serve_private_namespaces", "allow_malware_release", "approve_own_request", "external_sources",
	}
	mirrorOpeners = []string{
		"pull_without_token", "upstream_private_host", "upstream_plain_http", "upstream_file_hosts",
	}
	oidcOpeners = []string{"private_host"}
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

// opener reads the reason and the owner of key. open says whether the table opens the default with key. Without
// both texts the finding is at the key: a default that is open must say why, and who answers for it. A text for a
// key that opens nothing is refused, so no text in the file describes a setting that is not in force.
func (r tbl) opener(key string, open bool, reason, owner *string) {
	missing := false
	for i, dst := range []*string{reason, owner} {
		k := key + pairSuffixes[i]
		v, set := "", r.t.Has(k)
		if set {
			v, set = r.str(k)
			if !set {
				continue // the wrong type, reported by str
			}
		}
		switch {
		case open && !set:
			missing = true
		case open && strings.TrimSpace(v) == "":
			r.fail(k, "must not be empty.")
		case !open && set:
			r.fail(k, "is set and %s does not open its default. Remove the key.", key)
		default:
			*dst = v
		}
	}
	if missing {
		r.fail(key, "opens a strict default without %s_reason and %s_owner. Add both keys: why the default is "+
			"open, and who answers for it.", key, key)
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
