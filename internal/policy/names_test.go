// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"errors"
	"testing"
	"time"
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
		{"PyPI prefix with a trailing separator", NormalizePyPI, "acme_", "acme-", nil},
		{"PyPI refuses a slash", NormalizePyPI, "a/b", "", errPyPIChar},
		{"PyPI refuses a non-ASCII letter", NormalizePyPI, "caf\u00e9", "", errPyPIChar},
		{"npm keeps a scoped name", NormalizeNPM, "@acme/billing-client", "@acme/billing-client", nil},
		{"npm refuses uppercase", NormalizeNPM, "Event-Stream", "", errUppercase},
		{"Go keeps the case", NormalizeExact, "github.com/BurntSushi/toml", "github.com/BurntSushi/toml", nil},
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
		{"npm case", NormalizeNPM, "Event-Stream", "3.3.6", errUppercase},
		{"npm trailing space", NormalizeNPM, "event-stream ", "3.3.6", errSpace},
		{"npm tab inside", NormalizeNPM, "event\tstream", "3.3.6", errSpace},
		{"Go leading space", NormalizeExact, " event-stream", "3.3.6", errSpace},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, in := baseCase()
			l.Type = TypeLayer{Kind: TypeWithCooldown, Normalize: tt.norm,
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
	l.Packages = append(l.Packages, PackageLayer{Package: "requests", Cooldown: days(1)})
	if _, err := Merge(l); !errors.Is(err, errDuplicate) {
		t.Errorf("Merge with Requests and requests: error %v, want %v", err, errDuplicate)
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
		"type deny":        func(l *Layers) { l.Type.Deny = []Entry{{Package: "A", Reason: "r"}} },
		"type allow":       func(l *Layers) { l.Type.Allow = []Entry{{Package: "A", Reason: "r"}} },
		"mirror deny":      func(l *Layers) { l.Mirror.Deny = []Entry{{Package: "A", Reason: "r"}} },
		"mirror allow":     func(l *Layers) { l.Mirror.Allow = []Entry{{Package: "A", Reason: "r"}} },
		"exemption":        func(l *Layers) { l.Mirror.Exemptions = grant("A") },
		"malware release":  func(l *Layers) { l.Mirror.MalwareReleases = grant("A") },
		"namespace":        func(l *Layers) { l.Type.PrivateNamespaces = []string{"@A/*"} },
		"served namespace": func(l *Layers) { l.Mirror.ServePrivateNamespaces = []string{"@A/*"} },
		"package level":    func(l *Layers) { l.Packages = []PackageLayer{{Package: "A", Cooldown: days(1)}} },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			l := exampleLayers("npm-main")
			change(&l)
			if _, err := Merge(l); !errors.Is(err, errUppercase) {
				t.Errorf("Merge error = %v, want %v", err, errUppercase)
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
		{name: "not normalized", pkg: "Next", want: block(CodePolicyUnavailable, 0), decided: true},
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
