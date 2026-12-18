// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package nuget

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strings"
	"time"
)

// maxURLLen bounds a URL in an upstream document. The longest URL in the registration of Newtonsoft.Json on
// nuget.org had 164 bytes on 2026-12-18. Starting value.
const maxURLLen = 4096

// object decodes a JSON object into a map, so a key matches only in its exact case. Anything else, null included,
// is not an object.
func object(v json.RawMessage) (map[string]json.RawMessage, bool) {
	var m map[string]json.RawMessage
	if len(v) == 0 || json.Unmarshal(v, &m) != nil || m == nil {
		return nil, false
	}
	return m, true
}

// array decodes a JSON array. Anything else, null included, is not an array.
func array(v json.RawMessage) ([]json.RawMessage, bool) {
	var a []json.RawMessage
	if len(v) == 0 || json.Unmarshal(v, &a) != nil || a == nil {
		return nil, false
	}
	return a, true
}

// str decodes a JSON string.
func str(v json.RawMessage) (string, bool) {
	v = bytes.TrimSpace(v)
	if len(v) == 0 || v[0] != '"' {
		return "", false
	}
	var s string
	return s, json.Unmarshal(v, &s) == nil
}

// listed reads "listed": absent means listed
// (https://learn.microsoft.com/nuget/api/registration-base-url-resource#catalog-entry).
// Any value but true or false counts as not listed.
func listed(m map[string]json.RawMessage) bool {
	v, ok := m["listed"]
	if !ok {
		return true
	}
	var b bool
	return json.Unmarshal(v, &b) == nil && b
}

// unlistedYear is the year nuget.org writes into "published" when a package is unlisted
// (https://learn.microsoft.com/nuget/api/registration-base-url-resource#catalog-entry, and the catalog leaf in
// https://learn.microsoft.com/nuget/api/catalog-resource#package-details-catalog-items).
const unlistedYear = 1900

// publishTime reads "published" of a catalog entry or a catalog leaf, an ISO 8601 time such as
// "2026-09-21T10:12:19.923+00:00". It is zero when the time is missing, is not RFC 3339, lies in the year 1900 or
// before, or when the version is not listed: nuget.org sets "published" to the year 1900 when it unlists a package,
// so an unlisted version has no publish time, and the policy blocks it with publish-time-missing.
func publishTime(m map[string]json.RawMessage) time.Time {
	s, ok := str(m["published"])
	if !ok || !listed(m) {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || t.Year() <= unlistedYear {
		return time.Time{}
	}
	return t.UTC()
}

// validURL accepts an absolute http or https URL of printable ASCII with a host and without user information or
// fragment. The upstream client checks the address before it connects.
func validURL(s string) bool {
	if len(s) > maxURLLen || strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && u.Opaque == "" &&
		u.User == nil && u.Fragment == "" && !strings.HasSuffix(s, "#")
}

// quote returns s as a JSON string.
func quote(s string) json.RawMessage {
	b, _ := json.Marshal(s) // a string always marshals
	return b
}
