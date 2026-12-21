// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package entries

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/store"
)

// fakeSource holds entries in memory and counts the reads of them.
type fakeSource struct {
	changes int64
	lists   map[store.EntryList][]store.PolicyEntry
	reads   int
	err     error
	// exemptions are the exemptions of every mirror; exErr fails their read.
	exemptions []store.Exemption
	exErr      error
	// releases are the releases of every mirror; relErr fails their read.
	releases []store.MalwareRelease
	relErr   error
}

func (f *fakeSource) MalwareReleases(_ context.Context, mirror string) ([]store.MalwareRelease, error) {
	var out []store.MalwareRelease
	for _, r := range f.releases {
		if r.Mirror == mirror {
			out = append(out, r)
		}
	}
	return out, f.relErr
}

func (f *fakeSource) Exemptions(_ context.Context, mirror string) ([]store.Exemption, error) {
	var out []store.Exemption
	for _, e := range f.exemptions {
		if e.Mirror == mirror {
			out = append(out, e)
		}
	}
	return out, f.exErr
}

func (f *fakeSource) EntryChanges() int64 { return f.changes }

func (f *fakeSource) PolicyEntries(_ context.Context, list store.EntryList, ofType, mirror string) (
	[]store.PolicyEntry, error) {
	f.reads++
	if f.err != nil {
		return nil, f.err
	}
	var out []store.PolicyEntry
	for _, e := range f.lists[list] {
		if ofType == "" && mirror == "" || e.Level == store.LevelType && e.Scope == ofType ||
			e.Level == store.LevelMirror && e.Scope == mirror {
			out = append(out, e)
		}
	}
	return out, nil
}

// add adds an entry to the source and counts a change, as the triggers of the database do.
func (f *fakeSource) add(list store.EntryList, e store.PolicyEntry) {
	if f.lists == nil {
		f.lists = map[store.EntryList][]store.PolicyEntry{}
	}
	e.ID = int64(len(f.lists[store.DenyEntries]) + len(f.lists[store.AllowEntries]) + 1)
	f.lists[list] = append(f.lists[list], e)
	f.changes++
}

var entryAt = time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)

func row(level, scope, typ, pkg, version string) store.PolicyEntry {
	return store.PolicyEntry{Level: level, Scope: scope, Type: typ, Package: pkg, Version: version, Reason: "r",
		CreatedBy: "token:1111222233334444", CreatedAt: entryAt}
}

func npmPolicy(t *testing.T) *policy.Policy {
	t.Helper()
	r, _ := RulesOf("npm")
	week := 7 * 24 * time.Hour
	p, err := policy.Merge(policy.Layers{Global: policy.Global{Cooldown: &week},
		Type: policy.TypeLayer{Kind: r.Kind, Normalize: r.Normalize, DenyKey: r.DenyKey, ExactKey: r.ExactKey}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestPolicyReadsOnlyAfterAChange: the first request reads the entries, later requests read nothing while the count
// of changes stays, and a change is read by the next request.
func TestPolicyReadsOnlyAfterAChange(t *testing.T) {
	file := npmPolicy(t)
	m := NewMirror("npm-main", "npm", file)
	src := &fakeSource{}
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if p, bad, err := m.Policy(ctx, src, entryAt, nil); p != file || bad != nil || err != nil {
			t.Fatalf("no entries: %p %v %v", p, bad, err)
		}
	}
	if src.reads != 2 {
		t.Errorf("%d reads for three requests without a change, want the 2 lists once", src.reads)
	}
	src.add(store.DenyEntries, row(store.LevelMirror, "npm-main", "npm", "axios", "1.14.1"))
	src.add(store.AllowEntries, row(store.LevelType, "npm", "npm", "next", ""))
	src.add(store.DenyEntries, row(store.LevelMirror, "other", "npm", "left-pad", ""))
	first, _, err := m.Policy(ctx, src, entryAt, nil)
	if err != nil || first == nil || first == file {
		t.Fatalf("with entries: %p, %v", first, err)
	}
	again, _, _ := m.Policy(ctx, src, entryAt, nil)
	if again != first || src.reads != 4 {
		t.Errorf("a request without a change built the policy again: %d reads", src.reads)
	}
	if m.File() != file {
		t.Error("File is not the policy of the config file")
	}
}

// TestPolicyBadEntry: an entry that the rules refuse, or that was added for another package type, gives a nil
// policy and names the entry; report is called once per change. A read that fails is not kept.
func TestPolicyBadEntry(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name string
		list store.EntryList
		e    store.PolicyEntry
		want string
	}{
		{"name npm refuses", store.DenyEntries, row(store.LevelType, "npm", "npm", "caf\u00e9", ""),
			"deny entry 2 does not fit the rules of its package type"},
		{"allow entry for a prefix", store.AllowEntries, row(store.LevelMirror, "npm-main", "npm", "a*", ""),
			"allow entry 2 does not fit"},
		{"another package type", store.AllowEntries, row(store.LevelMirror, "npm-main", "pypi", "a", ""),
			"allow entry 2 was added for another package type"},
	} {
		src := &fakeSource{}
		src.add(store.DenyEntries, row(store.LevelType, "npm", "npm", "fine", ""))
		src.add(c.list, c.e)
		m := NewMirror("npm-main", "npm", npmPolicy(t))
		var reports []string
		report := func(b *BadEntry) { reports = append(reports, b.Error()) }
		for i := 0; i < 2; i++ {
			p, bad, err := m.Policy(ctx, src, entryAt, report)
			if p != nil || err != nil || bad == nil || !strings.Contains(bad.Error(), c.want) {
				t.Errorf("%s: %p %v %v", c.name, p, bad, err)
			}
		}
		if len(reports) != 1 {
			t.Errorf("%s: reported %d times: %v", c.name, len(reports), reports)
		}
	}
	src := &fakeSource{err: errors.New("disk")}
	m := NewMirror("npm-main", "npm", npmPolicy(t))
	for i := 0; i < 2; i++ {
		if _, _, err := m.Policy(ctx, src, entryAt, nil); err == nil {
			t.Error("a failed read gave a policy")
		}
	}
	if src.reads != 2 {
		t.Errorf("a failed read was kept: %d reads", src.reads)
	}
	src = &fakeSource{}
	src.add(store.DenyEntries, row(store.LevelType, "npm", "npm", "a", ""))
	if _, _, err := NewMirror("m", "npm", nil).Policy(ctx, src, entryAt, nil); err == nil {
		t.Error("entries added to a policy that did not merge")
	}
}

func TestCheckTypes(t *testing.T) {
	ctx := context.Background()
	src := &fakeSource{}
	src.add(store.DenyEntries, row(store.LevelMirror, "main", "npm", "a", ""))
	src.add(store.AllowEntries, row(store.LevelMirror, "main", "npm", "b", ""))
	src.add(store.DenyEntries, row(store.LevelMirror, "gone", "go", "example.com/x", ""))
	src.add(store.DenyEntries, row(store.LevelType, "npm", "npm", "c", ""))
	for _, c := range []struct {
		mirrors map[string]string
		want    string
	}{
		{map[string]string{"main": "npm"}, ""},
		{map[string]string{"main": "npm", "gone": "go"}, ""},
		{map[string]string{"main": "pypi"}, "allow entry 2 on mirror main (type npm, the mirror is pypi); " +
			"deny entry 1 on mirror main (type npm, the mirror is pypi). Remove them first"},
		{map[string]string{"gone": "npm"}, "deny entry 3 on mirror gone (type go, the mirror is npm)"},
	} {
		err := CheckTypes(ctx, src, c.mirrors)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%v: %v, want %q", c.mirrors, err, c.want)
		}
	}
	if err := CheckTypes(ctx, &fakeSource{err: errors.New("disk")}, nil); err == nil {
		t.Error("a failed read passed")
	}
}

func TestKey(t *testing.T) {
	r, ok := RulesOf("pypi")
	if !ok {
		t.Fatal("no rules for pypi")
	}
	a, n, err := Key(r, store.DenyEntries, store.LevelType, "pypi", policy.Entry{Package: "Event_Stream",
		Version: "v1.0", Reason: "r"})
	b, _, _ := Key(r, store.DenyEntries, store.LevelType, "pypi", policy.Entry{Package: "event-stream",
		Version: "1.0.0", Reason: "r"})
	if err != nil || a != b || n.Package != "event-stream" {
		t.Errorf("%q %q %+v, %v", a, b, n, err)
	}
	if _, _, err := Key(r, store.DenyEntries, store.LevelType, "pypi", policy.Entry{Package: "-x", Reason: "r"}); err == nil {
		t.Error("a name PyPI refuses has a key")
	}
	if _, ok := RulesOf("oci"); ok {
		t.Error("oci has rules but no adapter")
	}
}

func entryOf(pkg, version string) policy.Entry {
	return policy.Entry{Package: pkg, Version: version, Reason: "r"}
}

// TestPolicyExemptions: an active exemption of the mirror lifts the cooldown of its version; one that ended, one of
// another mirror, and one granted for another package type decide nothing; one that the rules refuse blocks the
// mirror and names its id; a failed read is no policy.
func TestPolicyExemptions(t *testing.T) {
	ctx := context.Background()
	ex := func(id int64, mirror, typ, version string, expires time.Time) store.Exemption {
		return store.Exemption{ID: id, Mirror: mirror, Type: typ, Package: "next", Version: version, Owner: "o",
			Reason: "r", Expires: expires}
	}
	later := entryAt.Add(time.Hour)
	src := &fakeSource{changes: 1, exemptions: []store.Exemption{ex(1, "npm-main", "npm", "16.5.2", later),
		ex(2, "npm-main", "npm", "16.5.3", entryAt), ex(3, "other", "npm", "16.5.4", later),
		ex(4, "npm-main", "pypi", "16.5.5", later)}}
	p, bad, err := NewMirror("npm-main", "npm", npmPolicy(t)).Policy(ctx, src, entryAt, nil)
	if err != nil || bad != nil {
		t.Fatalf("Policy: %v %v", bad, err)
	}
	for version, want := range map[string]policy.Code{"16.5.2": policy.CodeExemption,
		"16.5.3": policy.CodeCooldownActive, "16.5.4": policy.CodeCooldownActive, "16.5.5": policy.CodeCooldownActive} {
		d := policy.Decide(policy.Input{Now: entryAt, Confirmation: policy.Confirmation{Held: true,
			MaxAge: time.Minute}, Policy: p, Feed: policy.Feed{Status: policy.FeedNotListed, ReadAt: entryAt},
			Version: policy.Version{Package: "next", Version: version, Published: entryAt, PublishedKnown: true,
				Hash: policy.HashFirstSeen}})
		if d.Code != want {
			t.Errorf("%s: %+v, want %s", version, d, want)
		}
	}
	src.exemptions = append(src.exemptions, ex(5, "npm-main", "npm", "^1", later))
	src.changes++
	if _, bad, _ := NewMirror("npm-main", "npm", npmPolicy(t)).Policy(ctx, src, entryAt, nil); bad == nil ||
		bad.Error() != "exemption 5 does not fit the rules of its package type" {
		t.Errorf("a bad exemption: %v", bad)
	}
	src.exErr = errors.New("disk")
	if _, _, err := NewMirror("npm-main", "npm", npmPolicy(t)).Policy(ctx, src, entryAt, nil); err == nil {
		t.Error("a failed read of the exemptions gave a policy")
	}
}

// TestPolicyReleases: an active release of the mirror lets its version through while the feed lists it and the
// policy allows releases; one that ended, one of another mirror, and one of another package type decide nothing;
// one that the rules refuse blocks the mirror and names its id; a failed read is no policy. A release counts only
// for the reports it names.
func TestPolicyReleases(t *testing.T) {
	ctx := context.Background()
	rel := func(id int64, mirror, typ, version string, expires time.Time) store.MalwareRelease {
		return store.MalwareRelease{ID: id, Mirror: mirror, Type: typ, Package: "evil", Version: version, Owner: "o",
			Reason: "r", Expires: expires, Reports: []string{"MAL-1"}}
	}
	later := entryAt.Add(time.Hour)
	r, _ := RulesOf("npm")
	week := 7 * 24 * time.Hour
	file, err := policy.Merge(policy.Layers{Global: policy.Global{Cooldown: &week, AllowMalwareRelease: true},
		Type: policy.TypeLayer{Kind: r.Kind, Normalize: r.Normalize, DenyKey: r.DenyKey, ExactKey: r.ExactKey}})
	if err != nil {
		t.Fatal(err)
	}
	src := &fakeSource{changes: 1, releases: []store.MalwareRelease{rel(1, "npm-main", "npm", "1.0.0", later),
		rel(2, "npm-main", "npm", "1.0.1", entryAt), rel(3, "other", "npm", "1.0.2", later),
		rel(4, "npm-main", "pypi", "1.0.3", later)},
		exemptions: []store.Exemption{{ID: 9, Mirror: "npm-main", Type: "npm", Package: "evil", Version: "1.0.4",
			Owner: "o", Reason: "r", Expires: later}}}
	p, bad, err := NewMirror("npm-main", "npm", file).Policy(ctx, src, entryAt, nil)
	if err != nil || bad != nil {
		t.Fatalf("Policy: %v %v", bad, err)
	}
	decide := func(version string, reports ...string) policy.Code {
		return policy.Decide(policy.Input{Now: entryAt, Confirmation: policy.Confirmation{Held: true,
			MaxAge: time.Minute}, Policy: p, Feed: policy.Feed{Status: policy.FeedListed, ReadAt: entryAt,
			Reports: reports}, Version: policy.Version{Package: "evil", Version: version,
			Published: entryAt.Add(-30 * 24 * time.Hour), PublishedKnown: true, Hash: policy.HashFirstSeen}}).Code
	}
	for version, want := range map[string]policy.Code{"1.0.0": policy.CodeMalwareRelease,
		"1.0.1": policy.CodeMalware, "1.0.2": policy.CodeMalware, "1.0.3": policy.CodeMalware,
		"1.0.4": policy.CodeMalware} {
		if got := decide(version, "MAL-1"); got != want {
			t.Errorf("%s: %s, want %s", version, got, want)
		}
	}
	if got := decide("1.0.0", "MAL-1", "MAL-9"); got != policy.CodeMalware {
		t.Errorf("a new report: %s, want %s", got, policy.CodeMalware)
	}
	src.releases = append(src.releases, rel(5, "npm-main", "npm", "^1", later))
	src.changes++
	if _, bad, _ := NewMirror("npm-main", "npm", file).Policy(ctx, src, entryAt, nil); bad == nil ||
		bad.Error() != "malware release 5 does not fit the rules of its package type" {
		t.Errorf("a bad release: %v", bad)
	}
	src.relErr = errors.New("disk")
	if _, _, err := NewMirror("npm-main", "npm", file).Policy(ctx, src, entryAt, nil); err == nil {
		t.Error("a failed read of the releases gave a policy")
	}
}
