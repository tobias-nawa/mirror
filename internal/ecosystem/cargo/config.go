// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package cargo

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
)

// Limits on the upstream config.json.
const (
	// maxConfigBytes: the config.json of index.crates.io had 68 bytes on 2026-12-18. Starting value.
	maxConfigBytes = 64 << 10
	// maxURLLen bounds the "dl" template and the URL built from it. Starting value.
	maxURLLen = 2048
)

// The markers of the "dl" template (https://doc.rust-lang.org/cargo/reference/registry-index.html, "Index
// Configuration").
const (
	markCrate       = "{crate}"
	markVersion     = "{version}"
	markPrefix      = "{prefix}"
	markLowerPrefix = "{lowerprefix}"
	markChecksum    = "{sha256-checksum}"
)

var (
	errConfig = errors.New("config.json has no usable dl template")
	errDLURL  = errors.New("the dl template gives no absolute http or https URL without user information")
)

// parseConfig reads the "dl" template from the upstream config.json. The other keys do not matter to mirror: it
// never calls the web API under "api", and the core attaches the upstream credentials that "auth-required" asks
// for. cargo reads the file with a derived serde structure, so a key twice makes it unusable.
func parseConfig(raw []byte) (string, error) {
	m, err := readObject(raw)
	if err != nil {
		return "", err
	}
	dl, ok := str(m["dl"])
	if !ok || dl == "" || len(dl) > maxURLLen || strings.ContainsFunc(dl, func(r rune) bool {
		return r <= ' ' || r > '~'
	}) {
		return "", errConfig
	}
	return dl, nil
}

// downloadURL fills the "dl" template for one line, as cargo does: each marker is replaced by its value, and a
// template without any marker gets "/{crate}/{version}/download" appended. The prefix markers take the name as
// the line writes it, {lowerprefix} in lower case. The result must be an absolute http or https URL with a host,
// without user information and fragment; the upstream client checks the address before it connects.
func downloadURL(dl string, l line) (string, error) {
	marks := []string{markCrate, markVersion, markPrefix, markLowerPrefix, markChecksum}
	if !containsAny(dl, marks) {
		dl += "/" + markCrate + "/" + markVersion + "/download"
	}
	if l.cksum == "" && strings.Contains(dl, markChecksum) {
		return "", errDLURL
	}
	s := strings.NewReplacer(markCrate, l.name, markVersion, l.vers, markPrefix, prefix(l.name),
		markLowerPrefix, prefix(strings.ToLower(l.name)), markChecksum, l.cksum).Replace(dl)
	if len(s) > maxURLLen {
		return "", errDLURL
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Opaque != "" ||
		u.User != nil || u.Fragment != "" || strings.Contains(s, "#") {
		return "", errDLURL
	}
	return s, nil
}

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// mirrorConfig is the config.json mirror sends. "dl" points every download to mirror. "auth-required" makes cargo
// send its token for this registry with every request, downloads included (registry-index.html, "Index
// Configuration"). It is true unless the mirror serves pulls without a token, because cargo refuses to fetch from
// such a registry without a token configured. mirror checks the token on every request either way. "api" is left
// out, so cargo refuses
// publish, yank, owner, and search for this registry before it connects anywhere; a mirror answers none of them,
// and an "api" that named the upstream would hand that upstream the pull token of mirror.
type mirrorConfig struct {
	DL           string `json:"dl"`
	AuthRequired bool   `json:"auth-required"`
}

// renderConfig returns the config.json of mirror for base, an absolute http or https URL.
func renderConfig(base string, anonymous bool) ([]byte, error) {
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.RawQuery != "" ||
		u.Fragment != "" || strings.Contains(base, "{") {
		return nil, errors.New("cargo: base is not an absolute http or https URL without query and markers")
	}
	dl := strings.TrimSuffix(base, "/") + "/" + downloadPrefix + markCrate + "/" + markVersion + downloadSuffix
	cfg := mirrorConfig{DL: dl, AuthRequired: !anonymous}
	// json.Marshal fails only on values such as channels and functions, which mirrorConfig does not hold.
	body, _ := json.Marshal(cfg)
	return append(body, '\n'), nil
}
