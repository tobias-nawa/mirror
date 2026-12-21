// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"errors"
	"regexp"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/version"
)

// The current time and the feed read time of every example in docs/concepts/04-policy-model.md.
var (
	exampleNow    = at("2026-12-18T12:00:00Z")
	exampleFeedAt = at("2026-12-18T11:00:00Z")
)

// selfConfirmed is the confirmation of a single node: its own, with the default age limit.
var selfConfirmed = Confirmation{Held: true, MaxAge: DefaultConfirmationMaxAge}

func at(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func days(n int) *time.Duration {
	d := time.Duration(n) * 24 * time.Hour
	return &d
}

func npmType() TypeLayer {
	return TypeLayer{
		Kind:              TypeNPM,
		Normalize:         NormalizeNPM,
		DenyKey:           version.SemVerKey,
		ExactKey:          version.SemVerKey,
		PrivateNamespaces: []string{"@acme/*"},
		Deny:              []Entry{{Package: "event-stream", Version: "3.3.6", Reason: "incident"}},
		Allow:             []Entry{{Package: "typescript", Reason: "trusted publisher"}},
	}
}

// exampleLayers returns the layers of the mirrors of the examples table.
func exampleLayers(mirror string) Layers {
	l := Layers{Global: DefaultGlobal(), Type: npmType()}
	switch mirror {
	case "npm-ci":
		l.Mirror = MirrorLayer{Cooldown: days(7), InstallScripts: ScriptsBlock}
	case "npm-trial":
		l.Mirror = MirrorLayer{DryRun: &DryRun{On: true, Until: at("2026-12-31T00:00:00Z")}}
	case "npm-internal":
		l.Mirror = MirrorLayer{ServePrivateNamespaces: []string{"@acme/*"}}
	case "go-main":
		l.Type = goType()
	case "pypi-html":
		l.Type = TypeLayer{Kind: TypeWithCooldown, Normalize: NormalizePyPI, DenyKey: version.PEP440Key, ExactKey: version.PEP440Key}
	case "oci-main":
		l.Type = ociType()
	}
	return l
}

func goType() TypeLayer {
	return TypeLayer{Kind: TypeWithCooldown, Normalize: NormalizeExact, DenyKey: version.GoKey, ExactKey: version.GoKey}
}

// ociTag stands in for the version key of OCI, which its adapter brings: a tag as the distribution specification
// defines it (https://github.com/opencontainers/distribution-spec/blob/main/spec.md#pulling-manifests).
var ociTag = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$`)

func ociType() TypeLayer {
	key := func(v string) (string, error) {
		if !ociTag.MatchString(v) {
			return "", errors.New("not an OCI tag")
		}
		return v, nil
	}
	return TypeLayer{Kind: TypeWithoutCooldown, Normalize: NormalizeExact, DenyKey: key, ExactKey: key}
}

type example struct {
	name    string
	mirror  string
	version Version
	feed    Feed
	change  func(*Layers)
	want    Decision
}

func published(pkg, version, when string) Version {
	return Version{Package: pkg, Version: version, Published: at(when), PublishedKnown: true, Hash: HashMatch}
}

func exemption(pkg, version, expires string) func(*Layers) {
	return func(l *Layers) {
		l.Mirror.Exemptions = append(l.Mirror.Exemptions,
			Grant{Package: pkg, Version: version, Owner: "dev", Reason: "fix", Expires: at(expires)})
	}
}

func listed() Feed { return Feed{Status: FeedListed, ReadAt: exampleFeedAt} }

func examples() []example {
	next := published("next", "16.5.2", "2026-12-15T18:55:01Z")
	prettier := published("prettier", "3.10.3", "2026-12-14T03:00:08Z")
	requests := Version{Package: "requests", Version: "2.34.2", Hash: HashMatch}
	lodash := published("lodash", "4.18.1", "2026-04-01T21:01:20Z")
	lodash.Hash = HashMismatch
	chalk := published("chalk", "5.6.1", "2025-09-08T13:13:05Z")
	esbuild := published("esbuild", "0.28.2", "2026-08-08T20:00:55Z")
	esbuild.InstallScript = true
	cooldownUntil := func(until string) Decision {
		return Decision{Action: ActionBlock, Code: CodeCooldownActive, Check: 9, Until: at(until)}
	}
	return []example{
		{name: "1", mirror: "npm-main", version: next, want: cooldownUntil("2026-12-18T18:55:01Z")},
		{name: "2", mirror: "npm-main", version: next, change: exemption("next", "16.5.2", "2026-12-22T00:00:00Z"),
			want: serve(CodeExemption, 7)},
		{name: "3", mirror: "npm-main", version: next, change: exemption("next", "16.5.2", "2026-12-17T00:00:00Z"),
			want: cooldownUntil("2026-12-18T18:55:01Z")},
		{name: "4", mirror: "npm-main", version: published("vite", "8.4.4", "2026-12-15T11:32:38Z"),
			want: serve(CodeOK, 9)},
		{name: "5", mirror: "npm-ci", version: prettier, want: cooldownUntil("2026-12-21T03:00:08Z")},
		{name: "6", mirror: "npm-main", version: prettier, want: serve(CodeOK, 9)},
		{name: "7", mirror: "pypi-html", version: requests, want: block(CodePublishTimeMissing, 8)},
		{name: "8", mirror: "pypi-html", version: requests,
			change: exemption("requests", "2.34.2", "2026-12-31T00:00:00Z"), want: serve(CodeExemption, 7)},
		{name: "9", mirror: "npm-main", version: lodash, change: exemption("lodash", "4.18.1", "2026-12-22T00:00:00Z"),
			want: Decision{Action: ActionBlock, Code: CodeHashMismatch, Check: 4, Alert: true}},
		{name: "10", mirror: "npm-main", version: chalk, feed: listed(),
			want: Decision{Action: ActionBlock, Code: CodeMalware, Check: 3, Quarantine: true}},
		{name: "11", mirror: "npm-main", version: published("@acme/billing-client", "2.3.0", "2026-11-02T09:00:00Z"),
			want: block(CodePrivateNamespace, 1)},
		{name: "12", mirror: "npm-main", version: published("event-stream", "3.3.6", "2018-09-09T00:00:00Z"),
			change: exemption("event-stream", "3.3.6", "2026-12-22T00:00:00Z"), want: block(CodeDenyList, 2)},
		{name: "13", mirror: "npm-trial", version: published("next", "16.5.3", "2026-12-17T05:48:56Z"),
			want: Decision{Action: ActionServe, Code: CodeDryRun, Check: 9, Until: at("2026-12-20T05:48:56Z"),
				WouldBlock: CodeCooldownActive}},
		{name: "14", mirror: "npm-trial", version: chalk, feed: listed(),
			want: Decision{Action: ActionBlock, Code: CodeMalware, Check: 3, Quarantine: true}},
		{name: "15", mirror: "npm-main", version: published("typescript", "7.1.2", "2026-12-17T21:07:07Z"),
			want: serve(CodeAllowList, 6)},
		{name: "16", mirror: "go-main", version: published("golang.org/x/crypto", "v0.62.0", "2026-12-15T17:53:12Z"),
			want: cooldownUntil("2026-12-18T17:53:12Z")},
		{name: "17", mirror: "oci-main", version: Version{Package: "pause", Version: "3.10", Hash: HashMatch},
			want: serve(CodeOK, 4)},
		{name: "18", mirror: "npm-main", version: published("express", "5.3.0", "2026-10-09T12:56:54Z"),
			feed: Feed{Status: FeedNotListed}, want: block(CodeFeedUnavailable, 3)},
		{name: "19", mirror: "npm-main", version: chalk, feed: listed(),
			change: func(l *Layers) { l.Type.Allow = append(l.Type.Allow, Entry{Package: "chalk", Reason: "x"}) },
			want:   Decision{Action: ActionBlock, Code: CodeMalware, Check: 3, Quarantine: true}},
		{name: "20", mirror: "npm-ci", version: esbuild, change: exemption("esbuild", "0.28.2", "2026-12-22T00:00:00Z"),
			want: block(CodeInstallScript, 5)},
		{name: "21", mirror: "npm-main", version: chalk, feed: listed(), change: func(l *Layers) {
			l.Global.AllowMalwareRelease = true
			l.Mirror.MalwareReleases = []Grant{{Package: "chalk", Version: "5.6.1", Owner: "sec", Reason: "pinned",
				Expires: at("2026-12-20T00:00:00Z")}}
		}, want: serve(CodeMalwareRelease, 9)},
		{name: "22", mirror: "npm-internal", version: published("@acme/billing-client", "2.3.0", "2026-11-02T09:00:00Z"),
			want: serve(CodeOK, 9)},
	}
}

// exampleInput builds the input of an example: a single node, so the confirmation is its own and fresh. An example
// without a feed result has the feed read at 11:00 and the version not listed.
func exampleInput(t testing.TB, e example) Input {
	l := exampleLayers(e.mirror)
	if e.change != nil {
		e.change(&l)
	}
	p, err := Merge(l)
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	feed := e.feed
	if feed.Status == FeedUnknown && feed.ReadAt.IsZero() && feed.Reports == nil {
		feed = Feed{Status: FeedNotListed, ReadAt: exampleFeedAt}
	}
	return Input{Now: exampleNow, Confirmation: selfConfirmed, Policy: p, Feed: feed, Version: e.version}
}

func TestExamples(t *testing.T) {
	for _, e := range examples() {
		t.Run("example "+e.name, func(t *testing.T) {
			got := Decide(exampleInput(t, e))
			if got != e.want {
				t.Errorf("Decide = %+v, want %+v", got, e.want)
			}
			checkAgainstTable(t, got)
		})
	}
}

// TestExamplesCoverTheDocument fails when the policy model gets an example that this file does not reproduce.
func TestExamplesCoverTheDocument(t *testing.T) {
	doc := readPolicyModel(t)
	rows := tableRows(section(t, doc, "## Examples"), "| # |")
	if len(rows) != len(examples()) {
		t.Errorf("the policy model has %d examples, the test has %d", len(rows), len(examples()))
	}
	for i, row := range rows {
		if want := examples()[i].name; row[0] != want {
			t.Errorf("example row %d is %q, want %q", i+1, row[0], want)
		}
	}
}
