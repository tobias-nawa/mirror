// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"net/url"
	"slices"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/policy"
)

// fileHostAllowed reports whether the core may fetch a file from source, a URL of the metadata (decision 0045):
// from the origin of the upstream, or over https from a host the adapter declares for this public upstream or the
// mirror lists in upstream_file_hosts. Metadata that names any other host is not trusted, whatever hash it states:
// whoever changed the metadata could have changed the hash too.
func (r *request) fileHostAllowed(source string) bool {
	u, err := resolve(r.m.upstream, source)
	if err != nil {
		return false
	}
	up := r.m.upstream
	if u.Scheme == up.Scheme && strings.EqualFold(u.Hostname(), up.Hostname()) && port(u) == port(up) {
		return true
	}
	if u.Scheme != "https" || port(u) != "443" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if slices.Contains(r.m.fileHosts, host) {
		return true
	}
	fh, ok := r.a.(ecosystem.FileHoster)
	return ok && slices.Contains(fh.FileHosts(strings.ToLower(up.Hostname())), host)
}

// port returns the port of u, or the default port of its scheme.
func port(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "http" {
		return "80"
	}
	return "443"
}

// hostRefused is the decision for a file on a host that fileHostAllowed refuses. It is no decision of the policy,
// so no entry, exemption, or dry run lifts it (docs/concepts/04-policy-model.md, "Errors that are not
// decisions").
func hostRefused() policy.Decision {
	return policy.Decision{Action: policy.ActionBlock, Code: policy.Code(codeFileHostRefused)}
}
