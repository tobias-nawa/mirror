// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package nuget

import (
	"bytes"
	"encoding/json"
)

// textMembers are the members of a catalog entry that mirror passes on as they are, when the value has the type
// the documentation gives (https://learn.microsoft.com/nuget/api/registration-base-url-resource#catalog-entry).
// iconUrl, licenseUrl, projectUrl, and readmeUrl are left out: on nuget.org they point to the upstream, and a
// client that follows them would reach it without mirror.
var textMembers = map[string]func(json.RawMessage) bool{
	"authors": stringOrList, "description": isString, "language": isString, "licenseExpression": isString,
	"minClientVersion": isString, "requireLicenseAcceptance": isBool, "summary": isString, "tags": stringOrList,
	"title": isString,
}

func isString(v json.RawMessage) bool {
	_, ok := str(v)
	return ok
}

func isBool(v json.RawMessage) bool {
	var b bool
	return json.Unmarshal(v, &b) == nil
}

func stringOrList(v json.RawMessage) bool {
	var list []string
	return isString(v) || json.Unmarshal(v, &list) == nil && list != nil
}

// dependencyGroup is a package dependency group, with the members the documentation gives
// (https://learn.microsoft.com/nuget/api/registration-base-url-resource#package-dependency-group). The URL of the
// registration of a dependency is left out.
type dependencyGroup struct {
	TargetFramework string       `json:"targetFramework,omitempty"`
	Dependencies    []dependency `json:"dependencies,omitempty"`
}

type dependency struct {
	ID    string `json:"id"`
	Range string `json:"range,omitempty"`
}

// deprecation is a package deprecation
// (https://learn.microsoft.com/nuget/api/registration-base-url-resource#package-deprecation).
type deprecation struct {
	Reasons          []string    `json:"reasons"`
	Message          string      `json:"message,omitempty"`
	AlternatePackage *dependency `json:"alternatePackage,omitempty"`
}

// vulnerability is one entry of "vulnerabilities"
// (https://learn.microsoft.com/nuget/api/registration-base-url-resource#vulnerabilities). advisoryUrl points to the
// advisory, not to the upstream; one that validURL refuses is left out, as the client may open it.
type vulnerability struct {
	AdvisoryURL string `json:"advisoryUrl,omitempty"`
	Severity    string `json:"severity"`
}

func (v *vulnerability) UnmarshalJSON(b []byte) error {
	type plain vulnerability
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	if !validURL(p.AdvisoryURL) {
		p.AdvisoryURL = ""
	}
	*v = vulnerability(p)
	return nil
}

// catalogEntry returns the catalog entry of l as mirror writes it: the ID, the version, the listing state, and the
// publish time as the upstream states them, the URLs pointed to mirror, the text members, and the dependencies,
// deprecation, and vulnerabilities rebuilt from their documented members. A member that does not have its type is
// left out.
func catalogEntry(l leaf, self, content string) map[string]json.RawMessage {
	id, _ := str(l.entry["id"]) // readLeaf checked it
	out := map[string]json.RawMessage{
		"@id":            quote(self),
		"id":             quote(id),
		"version":        quote(l.version),
		"listed":         json.RawMessage("false"),
		"packageContent": quote(content),
	}
	if listed(l.entry) {
		out["listed"] = json.RawMessage("true")
	}
	if s, ok := str(l.entry["published"]); ok {
		out["published"] = quote(s)
	}
	for k, check := range textMembers {
		if v, ok := l.entry[k]; ok && check(v) {
			out[k] = v
		}
	}
	var groups []dependencyGroup
	rebuild(out, l.entry, "dependencyGroups", &groups)
	var dep deprecation
	rebuild(out, l.entry, "deprecation", &dep)
	var vulns []vulnerability
	rebuild(out, l.entry, "vulnerabilities", &vulns)
	return out
}

// rebuild decodes the member key of entry into v and writes v into out, or leaves the member out when it is null
// or does not decode.
func rebuild(out, entry map[string]json.RawMessage, key string, v any) {
	raw, ok := entry[key]
	if !ok || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, v) != nil {
		return
	}
	if data, err := json.Marshal(v); err == nil {
		out[key] = data
	}
}
