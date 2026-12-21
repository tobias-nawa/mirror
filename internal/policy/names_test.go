// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/version"
)

func TestNormalizers(t *testing.T) {
	tests := []struct {
		name    string
		norm    Normalizer
		in      string
		want    string
		wantErr error
	}{
		{"PyPI lowercase", NormalizePyPI, "Requests", "requests", nil},
		{"PyPI separators", NormalizePyPI, "Event_Stream", "event-stream", nil},
		{"PyPI run of separators", NormalizePyPI, "a._-b", "a-b", nil},
		{"PyPI dot", NormalizePyPI, "zope.interface", "zope-interface", nil},
		{"PyPI refuses a trailing separator", NormalizePyPI, "acme_", "", errPyPIChar},
		{"PyPI refuses a leading separator", NormalizePyPI, "-acme", "", errPyPIChar},
		{"PyPI refuses an empty name", NormalizePyPI, "", "", errPyPIChar},
		{"PyPI keeps one character", NormalizePyPI, "Z", "z", nil},
		{"PyPI refuses a slash", NormalizePyPI, "a/b", "", errPyPIChar},
		{"PyPI refuses a non-ASCII letter", NormalizePyPI, "caf\u00e9", "", errPyPIChar},
		{"npm keeps a scoped name", NormalizeNPM, "@acme/billing-client", "@acme/billing-client", nil},
		{"npm keeps the case of an old name", NormalizeNPM, "JSONStream", "JSONStream", nil},
		{"npm refuses an empty name", NormalizeNPM, "", "", errNPMName},
		{"npm refuses 215 characters", NormalizeNPM, strings.Repeat("a", 215), "", errNPMName},
		{"npm keeps 214 characters", NormalizeNPM, strings.Repeat("a", 214), strings.Repeat("a", 214), nil},
		{"npm refuses a leading dot", NormalizeNPM, ".bin", "", errNPMName},
		{"npm refuses a leading underscore", NormalizeNPM, "_x", "", errNPMName},
		{"npm refuses a scope without a name", NormalizeNPM, "@acme/", "", errNPMName},
		{"npm refuses a scope without a slash", NormalizeNPM, "@acme", "", errNPMName},
		{"npm refuses an empty scope", NormalizeNPM, "@/x", "", errNPMName},
		{"npm refuses a space", NormalizeNPM, "a b", "", errNPMName},
		{"npm refuses a leading dash", NormalizeNPM, "-x", "", errNPMName},
		{"npm refuses node_modules", NormalizeNPM, "Node_Modules", "", errNPMName},
		{"npm refuses favicon.ico", NormalizeNPM, "favicon.ico", "", errNPMName},
		{"npm refuses a slash outside a scope", NormalizeNPM, "a/b", "", errNPMName},
		{"npm refuses a character encodeURIComponent changes", NormalizeNPM, "a%20b", "", errNPMName},
		{"npm refuses a non-ASCII letter", NormalizeNPM, "caf\u00e9", "", errNPMName},
		{"npm refuses a scope that starts with a dot", NormalizeNPM, "@../x", "", errNPMName},
		{"npm refuses a scoped name that starts with a dot", NormalizeNPM, "@acme/.x", "", errNPMName},
		{"npm keeps the characters encodeURIComponent keeps", NormalizeNPM, "a-_.!~*'()Z9", "a-_.!~*'()Z9", nil},
		{"Go keeps the case", NormalizeGo, "github.com/BurntSushi/toml", "github.com/BurntSushi/toml", nil},
		{"Go keeps a tilde", NormalizeGo, "example.com/a~b/v2", "example.com/a~b/v2", nil},
		{"Go refuses the encoded form", NormalizeGo, "github.com/!burnt!sushi/toml", "", errGoPath},
		{"Go refuses a first element without a dot", NormalizeGo, "localhost/x", "", errGoPath},
		{"Go refuses an upper-case domain", NormalizeGo, "GitHub.com/x", "", errGoPath},
		{"Go refuses a leading dash", NormalizeGo, "-x.com/y", "", errGoPath},
		{"Go refuses an empty element", NormalizeGo, "x.com//y", "", errGoPath},
		{"Go refuses a trailing slash", NormalizeGo, "x.com/y/", "", errGoPath},
		{"Go refuses a dot at the start of an element", NormalizeGo, "x.com/.y", "", errGoPath},
		{"Go refuses a dot at the end of an element", NormalizeGo, "x.com/y.", "", errGoPath},
		{"Go refuses a reserved Windows name", NormalizeGo, "x.com/nul.txt", "", errGoPath},
		{"Go refuses a Windows short name", NormalizeGo, "x.com/abc~1", "", errGoPath},
		{"Go keeps a tilde not followed by digits", NormalizeGo, "x.com/abc~", "x.com/abc~", nil},
		{"Go refuses a non-ASCII letter", NormalizeGo, "x.com/caf\u00e9", "", errGoPath},
		{"Go refuses an empty path", NormalizeGo, "", "", errGoPath},
		{"Cargo lowercase and underscore", NormalizeCargo, "Serde_JSON", "serde-json", nil},
		{"Cargo keeps a dash and digits", NormalizeCargo, "base64-url2", "base64-url2", nil},
		{"Cargo keeps 64 characters", NormalizeCargo, strings.Repeat("a", 64), strings.Repeat("a", 64), nil},
		{"Cargo refuses 65 characters", NormalizeCargo, strings.Repeat("a", 65), "", errCargoName},
		{"Cargo refuses an empty name", NormalizeCargo, "", "", errCargoName},
		{"Cargo refuses a leading digit", NormalizeCargo, "1password", "", errCargoName},
		{"Cargo refuses a leading underscore", NormalizeCargo, "_x", "", errCargoName},
		{"Cargo refuses a leading dash", NormalizeCargo, "-x", "", errCargoName},
		{"Cargo refuses a dot", NormalizeCargo, "a.b", "", errCargoName},
		{"Cargo refuses a slash", NormalizeCargo, "a/b", "", errCargoName},
		{"Cargo refuses a non-ASCII letter", NormalizeCargo, "caf\u00e9", "", errCargoName},
		{"Cargo underscore inside", NormalizeCargo, "Tokio_a", "tokio-a", nil},
		{"OCI keeps a path", NormalizeOCI, "library/alpine", "library/alpine", nil},
		{"OCI keeps separators", NormalizeOCI, "a.b__c--d/e_f", "a.b__c--d/e_f", nil},
		{"OCI refuses upper case", NormalizeOCI, "Library/alpine", "", errOCIName},
		{"OCI refuses an empty component", NormalizeOCI, "a//b", "", errOCIName},
		{"OCI refuses 256 characters", NormalizeOCI, strings.Repeat("a", 256), "", errOCIName},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.norm(tt.in)
			if got != tt.want || !errors.Is(err, tt.wantErr) {
				t.Errorf("normalize(%q) = %q, %v; want %q, %v", tt.in, got, err, tt.want, tt.wantErr)
			}
		})
	}
}

// A deny entry written in another form of the name blocks the version, or Merge refuses it.
func TestDenyEntryIsNormalized(t *testing.T) {
	tests := []struct {
		name    string
		norm    Normalizer
		entry   string
		version string
		wantErr error
	}{
		{"PyPI case", NormalizePyPI, "Event-Stream", "3.3.6", nil},
		{"PyPI underscore", NormalizePyPI, "event_stream", "3.3.6", nil},
		{"PyPI prefix", NormalizePyPI, "Event_*", "", nil},
		{"PyPI trailing space", NormalizePyPI, "event-stream ", "3.3.6", errSpace},
		{"npm leading dot", NormalizeNPM, ".event-stream", "3.3.6", errNPMName},
		{"npm trailing space", NormalizeNPM, "event-stream ", "3.3.6", errSpace},
		{"npm tab inside", NormalizeNPM, "event\tstream", "3.3.6", errSpace},
		{"Go leading space", NormalizeExact, " event-stream", "3.3.6", errSpace},
		{"Cargo case and underscore", NormalizeCargo, "Event_Stream", "3.3.6", nil},
		{"Cargo prefix", NormalizeCargo, "Event_*", "", nil},
		{"Cargo dot", NormalizeCargo, "event.stream", "3.3.6", errCargoName},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, in := baseCase()
			l.Type = TypeLayer{Kind: TypeWithCooldown, Normalize: tt.norm, DenyKey: version.SemVerKey, ExactKey: version.SemVerKey,
				Deny: []Entry{{Package: tt.entry, Version: tt.version, Reason: "incident"}}}
			p, err := Merge(l)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Merge error = %v, want %v", err, tt.wantErr)
			}
			in.Policy = p
			in.Version = published("event-stream", "3.3.6", "2018-09-09T00:00:00Z")
			if d := Decide(in); d.Action == ActionServe {
				t.Errorf("deny entry %q: Decide = %+v, want a block", tt.entry, d)
			}
		})
	}
}

func TestPackageCooldownIsNormalized(t *testing.T) {
	l := exampleLayers("pypi-html")
	l.Packages = []PackageLayer{{Package: "Requests", Cooldown: days(7)}}
	p, err := Merge(l)
	if err != nil {
		t.Fatal(err)
	}
	_, in := baseCase()
	in.Policy = p
	in.Version = published("requests", "2.34.2", "2026-12-14T12:00:00Z")
	want := Decision{Action: ActionBlock, Code: CodeCooldownActive, Check: 9, Until: at("2026-12-21T12:00:00Z")}
	if d := Decide(in); d != want {
		t.Errorf("Decide = %+v, want %+v", d, want)
	}
	in.Version.Package = "Requests"
	if d := Decide(in); d != block(CodePolicyUnavailable, 0) {
		t.Errorf("Decide for the name Requests = %+v, want policy-unavailable", d)
	}
	l.Packages = append(l.Packages, PackageLayer{Package: "requests", Cooldown: days(1)})
	if _, err := Merge(l); !errors.Is(err, errDuplicate) {
		t.Errorf("Merge with Requests and requests: error %v, want %v", err, errDuplicate)
	}
}

// A deny entry Foo_Bar blocks the crate foo-bar, and two package levels for one crate are a duplicate.
func TestCargoNames(t *testing.T) {
	l, in := baseCase()
	l.Type = TypeLayer{Kind: TypeWithCooldown, Normalize: NormalizeCargo, DenyKey: version.SemVerKey, ExactKey: version.SemVerKey,
		Deny: []Entry{{Package: "Foo_Bar", Reason: "incident"}}}
	p, err := Merge(l)
	if err != nil {
		t.Fatal(err)
	}
	in.Policy = p
	in.Version = published("foo-bar", "1.0.0", "2018-09-09T00:00:00Z")
	if d := Decide(in); d.Code != CodeDenyList {
		t.Errorf("Decide for foo-bar = %+v, want deny-list", d)
	}
	in.Version.Package = "foo_bar"
	if d := Decide(in); d.Action == ActionServe {
		t.Errorf("Decide for the name foo_bar = %+v, want a block", d)
	}
	l.Packages = []PackageLayer{{Package: "foo-bar", Cooldown: days(7)}, {Package: "foo_bar", Cooldown: days(1)}}
	if _, err := Merge(l); !errors.Is(err, errDuplicate) {
		t.Errorf("Merge with foo-bar and foo_bar: error %v, want %v", err, errDuplicate)
	}
}

func TestMergeNeedsANormalizer(t *testing.T) {
	l := exampleLayers("npm-main")
	l.Type.Normalize = nil
	if _, err := Merge(l); !errors.Is(err, errNoNormalizer) {
		t.Errorf("Merge error = %v, want %v", err, errNoNormalizer)
	}
}

func TestMergeNormalizesEveryName(t *testing.T) {
	grant := func(pkg string) []Grant {
		return []Grant{{Package: pkg, Version: "1.0.0", Owner: "o", Reason: "r", Expires: exampleNow.Add(time.Hour)}}
	}
	changes := map[string]func(*Layers){
		"type deny":        func(l *Layers) { l.Type.Deny = []Entry{{Package: ".a", Reason: "r"}} },
		"type allow":       func(l *Layers) { l.Type.Allow = []Entry{{Package: ".a", Reason: "r"}} },
		"mirror deny":      func(l *Layers) { l.Mirror.Deny = []Entry{{Package: ".a", Reason: "r"}} },
		"mirror allow":     func(l *Layers) { l.Mirror.Allow = []Entry{{Package: ".a", Reason: "r"}} },
		"exemption":        func(l *Layers) { l.Mirror.Exemptions = grant(".a") },
		"malware release":  func(l *Layers) { l.Mirror.MalwareReleases = grant(".a") },
		"namespace":        func(l *Layers) { l.Type.PrivateNamespaces = []string{"_a*"} },
		"served namespace": func(l *Layers) { l.Mirror.ServePrivateNamespaces = []string{"_a*"} },
		"package level":    func(l *Layers) { l.Packages = []PackageLayer{{Package: ".a", Cooldown: days(1)}} },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			l := exampleLayers("npm-main")
			change(&l)
			if _, err := Merge(l); !errors.Is(err, errNPMName) {
				t.Errorf("Merge error = %v, want %v", err, errNPMName)
			}
		})
	}
}

// Example 11 of the policy model: every request under a name in a private namespace is blocked before mirror asks
// the upstream, so no version and no hash is known yet.
func TestDecideName(t *testing.T) {
	l := exampleLayers("npm-main")
	l.Mirror.Deny = []Entry{{Package: "left-pad", Reason: "incident"}}
	p, err := Merge(l)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		pkg     string
		change  func(*NameInput)
		want    Decision
		decided bool
	}{
		{name: "private namespace", pkg: "@acme/billing-client", want: block(CodePrivateNamespace, 1), decided: true},
		{name: "whole package denied", pkg: "left-pad", want: block(CodeDenyList, 2), decided: true},
		{name: "one version denied", pkg: "event-stream"},
		{name: "allowed name", pkg: "next"},
		{name: "not an npm name", pkg: "_next", want: block(CodePolicyUnavailable, 0), decided: true},
		{name: "no name", pkg: "", want: block(CodePolicyUnavailable, 0), decided: true},
		{name: "no policy", pkg: "next", change: func(in *NameInput) { in.Policy = nil },
			want: block(CodePolicyUnavailable, 0), decided: true},
		{name: "no time", pkg: "next", change: func(in *NameInput) { in.Now = time.Time{} },
			want: block(CodePolicyUnavailable, 0), decided: true},
		{name: "stale confirmation", pkg: "@acme/billing-client",
			change: func(in *NameInput) { in.Confirmation.Age = time.Minute },
			want:   Decision{Action: ActionNone, Code: CodeNoQuorum}, decided: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := NameInput{Now: exampleNow, Confirmation: selfConfirmed, Policy: p, Package: tt.pkg}
			if tt.change != nil {
				tt.change(&in)
			}
			got, decided := DecideName(in)
			if got != tt.want || decided != tt.decided {
				t.Errorf("DecideName = %+v, %v; want %+v, %v", got, decided, tt.want, tt.decided)
			}
		})
	}
}

// Old npm names keep their uppercase letters, and the registry holds JSONStream apart from jsonstream.
func TestNPMNameKeepsItsCase(t *testing.T) {
	tests := []struct {
		name string
		deny []Entry
		pkg  string
		want Code
	}{
		{name: "JSONStream served", pkg: "JSONStream", want: CodeOK},
		{name: "deny JSONStream blocks JSONStream", deny: []Entry{{Package: "JSONStream", Reason: "r"}},
			pkg: "JSONStream", want: CodeDenyList},
		{name: "deny JSONStream serves jsonstream", deny: []Entry{{Package: "JSONStream", Reason: "r"}},
			pkg: "jsonstream", want: CodeOK},
		{name: "deny prefix JSON blocks JSONStream", deny: []Entry{{Package: "JSON*", Reason: "r"}},
			pkg: "JSONStream", want: CodeDenyList},
		{name: "deny prefix @acme/ blocks a scoped name", deny: []Entry{{Package: "@acme/*", Reason: "r"}},
			pkg: "@acme/x", want: CodeDenyList},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := decideWith(t, func(l *Layers) {
				l.Type.PrivateNamespaces = nil
				l.Mirror.Deny = tt.deny
			}, func(in *Input) {
				in.Version.Package = tt.pkg
				in.Version.Published = at("2020-01-01T00:00:00Z")
			})
			if got.Code != tt.want {
				t.Errorf("Decide = %+v, want code %q", got, tt.want)
			}
		})
	}
}

func TestNormalizerThatChangesThePrefixEnd(t *testing.T) {
	upper := func(s string) (string, error) { return strings.ToUpper(s), nil }
	if _, err := normalizeName(upper, "ab*"); !errors.Is(err, errPrefixEnd) {
		t.Errorf("normalizeName error = %v, want %v", err, errPrefixEnd)
	}
}

// FuzzNameRules: every name a rule takes is ASCII without a space, and its normal form is a fixed point: the rule
// takes it and leaves it as it is, so an entry and a request meet in one form.
func FuzzNameRules(f *testing.F) {
	for _, s := range []string{"github.com/BurntSushi/toml", "x.com/nul", "@acme/x", "node_modules", "Event_Stream",
		"-x", "a~1", "caf\u00e9", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for i, norm := range []Normalizer{NormalizeGo, NormalizeNPM, NormalizePyPI} {
			n, err := norm(s)
			if err != nil {
				continue
			}
			again, err := norm(n)
			if err != nil || again != n || strings.ContainsFunc(n, func(r rune) bool { return r > 0x7e || r <= ' ' }) {
				t.Fatalf("rule %d: %q gives %q, then %q, %v", i, s, n, again, err)
			}
		}
	})
}
