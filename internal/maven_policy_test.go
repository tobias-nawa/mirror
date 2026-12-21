// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/maven"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/version"
)

// newMaven returns the Maven adapter with the rules the core passes to it, the ones of the policy and the version
// package. The adapter's own tests cannot import those packages (docs/concepts/06-architecture.md, "Layer rules").
func newMaven(t *testing.T) *maven.Adapter {
	t.Helper()
	a, err := maven.New(maven.Options{Normalize: policy.NormalizeMaven, VersionKey: version.MavenKey,
		Compare: version.MavenCompare})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestMavenWithPolicyRules(t *testing.T) {
	t.Parallel()
	a := newMaven(t)
	tests := []struct{ path, pkg, version string }{
		{"com/google/guava/guava/maven-metadata.xml", "com.google.guava:guava", ""},
		{"com/google/guava/guava/33.4.0-jre/guava-33.4.0-jre.jar", "com.google.guava:guava", "33.4.0-jre"},
		{"org/webjars/npm/angular__core/1.0.0-RC.1/angular__core-1.0.0-RC.1.pom", "org.webjars.npm:angular__core",
			"1.0.0-RC.1"},
		{"JUnit/JUnit/3.8.1/JUnit-3.8.1.jar.sha1", "JUnit:JUnit", "3.8.1"},
	}
	for _, tt := range tests {
		req, err := a.Parse("GET", tt.path, "")
		if err != nil {
			t.Fatalf("Parse(%q): %v", tt.path, err)
		}
		if req.Package != tt.pkg || req.Version != tt.version {
			t.Errorf("Parse(%q) = %s %s, want %s %s", tt.path, req.Package, req.Version, tt.pkg, tt.version)
		}
		if n, err := policy.NormalizeMaven(req.Package); err != nil || n != req.Package {
			t.Errorf("the policy does not take %q as a normalized name", req.Package)
		}
	}
	for _, path := range []string{"g/a/1.0-SNAPSHOT/a-1.0-SNAPSHOT.jar", "g/a/1.0-20240101.123456-1/a.jar",
		"g/a/1.0~1/a-1.0~1.jar", "com/acme/internal-lib/1.0-SNAPSHOT/maven-metadata.xml",
		"com/acme/internal-lib/1.0/maven-metadata.xml"} {
		if _, err := a.Parse("GET", path, ""); err == nil {
			t.Errorf("Parse(%q) accepted the path", path)
		}
	}
}

// TestMavenDenyEntryMeetsEverySpelling decides the versions the adapter reads from requests against a deny entry
// for 2.0: every spelling Maven calls equal to it is blocked, and 2.0.1 is not.
func TestMavenDenyEntryMeetsEverySpelling(t *testing.T) {
	t.Parallel()
	a := newMaven(t)
	l := policy.Layers{Global: policy.DefaultGlobal(), Type: policy.TypeLayer{Kind: policy.TypeWithCooldown,
		Normalize: policy.NormalizeMaven, DenyKey: version.MavenKey, ExactKey: version.MavenExact,
		Deny: []policy.Entry{{Package: "org.example:lib", Version: "2.0", Reason: "incident"}}}}
	p, err := policy.Merge(l)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		version string
		want    policy.Code
	}{
		{"2.0", policy.CodeDenyList}, {"2", policy.CodeDenyList}, {"2.0.0", policy.CodeDenyList},
		{"2.0-GA", policy.CodeDenyList}, {"2.0.FINAL", policy.CodeDenyList}, {"2.0.1", policy.CodeOK},
	}
	for _, tt := range tests {
		req, err := a.Parse("GET", "org/example/lib/"+tt.version+"/lib-"+tt.version+".jar", "")
		if err != nil {
			t.Fatal(err)
		}
		d := decideMaven(p, now, req.Package, req.Version, now.Add(-30*24*time.Hour))
		if d.Code != tt.want {
			t.Errorf("Decide(%s) = %+v, want %s", tt.version, d, tt.want)
		}
	}
}

// TestMavenAllowEntryMeetsOneSpelling decides young versions the adapter reads from requests against an allow
// entry for 1.0: the entry lifts the cooldown of the files under 1.0/ only, because 1.0.0 and 1-ga are separate
// versions with their own files in the repository.
func TestMavenAllowEntryMeetsOneSpelling(t *testing.T) {
	t.Parallel()
	a := newMaven(t)
	l := policy.Layers{Global: policy.DefaultGlobal(), Type: policy.TypeLayer{Kind: policy.TypeWithCooldown,
		Normalize: policy.NormalizeMaven, DenyKey: version.MavenKey, ExactKey: version.MavenExact,
		Allow: []policy.Entry{{Package: "org.example:lib", Version: "1.0", Reason: "vetted"}}}}
	p, err := policy.Merge(l)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		version string
		want    policy.Code
	}{
		{"1.0", policy.CodeAllowList}, {"1.0.0", policy.CodeCooldownActive}, {"1-ga", policy.CodeCooldownActive},
		{"1.0.0.RELEASE", policy.CodeCooldownActive}, {"1.0.FINAL", policy.CodeCooldownActive},
	}
	for _, tt := range tests {
		req, err := a.Parse("GET", "org/example/lib/"+tt.version+"/lib-"+tt.version+".jar", "")
		if err != nil {
			t.Fatal(err)
		}
		if d := decideMaven(p, now, req.Package, req.Version, now.Add(-time.Hour)); d.Code != tt.want {
			t.Errorf("Decide(%s) = %+v, want %s", tt.version, d, tt.want)
		}
	}
}

// decideMaven decides one version on a single node with a fresh feed and a first-seen hash.
func decideMaven(p *policy.Policy, now time.Time, pkg, v string, published time.Time) policy.Decision {
	return policy.Decide(policy.Input{Now: now, Confirmation: policy.Confirmation{Held: true}, Policy: p,
		Feed: policy.Feed{Status: policy.FeedNotListed, ReadAt: now}, Version: policy.Version{Package: pkg,
			Version: v, Published: published, PublishedKnown: !published.IsZero(), Hash: policy.HashFirstSeen}})
}

// listFetcher serves one maven-metadata.xml and the POM times of its versions.
type listFetcher struct {
	doc   string
	times map[string]time.Time
}

func (f listFetcher) Get(ctx context.Context, source, accept string) (io.ReadCloser, error) {
	if source != "org/example/lib/maven-metadata.xml" {
		return nil, ecosystem.ErrNotFound
	}
	return io.NopCloser(strings.NewReader(f.doc)), nil
}

func (f listFetcher) ModTime(ctx context.Context, source string) (time.Time, error) {
	t, ok := f.times[source]
	if !ok {
		return time.Time{}, ecosystem.ErrNotFound
	}
	return t, nil
}

// TestMavenListWithCooldown runs a version list through the adapter and the policy as the core does: the version in
// its cooldown leaves the list, and release moves to the newest served version by Maven's order, where 1.10 is
// newer than 1.9 and 1.10-rc1 older than 1.10.
func TestMavenListWithCooldown(t *testing.T) {
	t.Parallel()
	a := newMaven(t)
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	old, young := now.Add(-30*24*time.Hour), now.Add(-time.Hour)
	f := listFetcher{
		doc: `<metadata><groupId>org.example</groupId><artifactId>lib</artifactId><versioning>` +
			`<latest>2.0</latest><release>2.0</release><versions><version>1.9</version><version>1.10-rc1</version>` +
			`<version>1.10</version><version>2.0</version></versions></versioning></metadata>`,
		times: map[string]time.Time{"org/example/lib/1.9/lib-1.9.pom": old, "org/example/lib/1.10-rc1/lib-1.10-rc1.pom": old,
			"org/example/lib/1.10/lib-1.10.pom": old, "org/example/lib/2.0/lib-2.0.pom": young},
	}
	p, err := policy.Merge(policy.Layers{Global: policy.DefaultGlobal(), Type: policy.TypeLayer{
		Kind: policy.TypeWithCooldown, Normalize: policy.NormalizeMaven, DenyKey: version.MavenKey, ExactKey: version.MavenExact}})
	if err != nil {
		t.Fatal(err)
	}
	req, err := a.Parse("GET", "org/example/lib/maven-metadata.xml", "")
	if err != nil {
		t.Fatal(err)
	}
	md, err := a.Metadata(context.Background(), f, req)
	if err != nil {
		t.Fatal(err)
	}
	hidden := map[string]bool{}
	for _, v := range md.Versions {
		d := decideMaven(p, now, v.Package, v.Version, v.Published)
		hidden[v.Version] = d.Action != policy.ActionServe
	}
	var b bytes.Buffer
	if err := a.Render(&b, req, md, hidden, "https://mirror.example/maven/central"); err != nil {
		t.Fatal(err)
	}
	got := b.String()
	if !strings.Contains(got, "<release>1.10</release>") || strings.Contains(got, ">2.0<") {
		t.Errorf("Render =\n%s", got)
	}
}
