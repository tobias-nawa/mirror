// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package packages

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

func versions(p service.Page[VersionView], err error) string {
	if err != nil {
		return code(err)
	}
	var out []string
	for _, v := range p.Items {
		s := v.Version
		if !v.Decision.Serve {
			s += "!"
		}
		out = append(out, s)
	}
	if p.Next != "" {
		out = append(out, "next")
	}
	return strings.Join(out, " ")
}

func TestListVersions(t *testing.T) {
	f := packagesFixture(t)
	f.published("npm", "left-pad", "1.9.0", "", day(20))
	f.blocked["1.10.0"] = true
	list := func(raw string) string {
		return versions(f.ops.ListVersions(f.ctx, f.reader, "npm-main", f.query(raw, VersionListParams)))
	}
	for _, c := range []struct{ query, want string }{
		{"package=left-pad", "1.10.0! 1.9.0 1.3.0 2.0.0"},
		{"package=left-pad&sort=published", "2.0.0 1.3.0 1.9.0 1.10.0!"},
		{"package=left-pad&sort=version", "1.3.0 1.9.0 1.10.0! 2.0.0"},
		{"package=left-pad&sort=-version", "2.0.0 1.10.0! 1.9.0 1.3.0"},
		{"package=left-pad&result=block", "1.10.0!"},
		{"package=left-pad&result=serve&sort=version", "1.3.0 1.9.0 2.0.0"},
		{"package=left-pad&sort=version&limit=2", "1.3.0 1.9.0 next"},
		{"package=gone", "not-found"},
		{"", "invalid-request"},
		{"package=left-pad&result=maybe", "invalid-request"},
		{"package=left-pad&sort=size", "invalid-request"},
		{"package=left-pad&limit=501", "invalid-request"},
	} {
		if got := list(c.query); got != c.want {
			t.Errorf("%q: %s, want %s", c.query, got, c.want)
		}
	}
	p, err := f.ops.ListVersions(f.ctx, f.reader, "npm-main", f.query("package=left-pad&sort=version&limit=2",
		VersionListParams))
	if err != nil {
		t.Fatal(err)
	}
	if got := list("package=left-pad&sort=version&limit=2&cursor=" + p.Next); got != "1.10.0! 2.0.0" {
		t.Errorf("second page: %s", got)
	}
	d := p.Items[0].Decision
	if d.Code != "ok" || !d.DecidedAt.Equal(start) || !strings.Contains(d.Message, "served npm package left-pad") {
		t.Errorf("decision: %+v", d)
	}
	if _, err := f.ops.ListVersions(f.ctx, f.nobody, "npm-main", f.query("package=x", VersionListParams)); code(err) !=
		"forbidden" {
		t.Errorf("scope: %v", err)
	}
	f.decideErr = errDisk
	for _, q := range []string{"package=left-pad", "package=left-pad&result=serve"} {
		if got := list(q); got != "internal" {
			t.Errorf("a failed decision, %s: %s", q, got)
		}
	}
}

// TestDecideAllFallback: a Decider without StoredDecisions decides each version.
func TestDecideAllFallback(t *testing.T) {
	f := newFixtureWith(t, func(f *fixture) service.Decider { return oneDecider{f} })
	f.published("npm", "left-pad", "1.3.0", "", day(30))
	f.published("npm", "left-pad", "0.0.1", "", day(40))
	got := versions(f.ops.ListVersions(f.ctx, f.reader, "npm-main", f.query("package=left-pad", VersionListParams)))
	if got != "1.3.0 0.0.1!" || f.many != 0 {
		t.Errorf("ListVersions = %s, many %d", got, f.many)
	}
	if v, err := f.ops.GetVersion(f.ctx, f.reader, "npm-main", f.query("package=left-pad&version=1.3.0",
		VersionParams)); err != nil || v.Feed.Listed || v.Decision.Code != "ok" || !v.Feed.ReadAt.IsZero() {
		t.Errorf("GetVersion = %+v, %v", v, err)
	}
	f.decideErr = errDisk
	if got := versions(f.ops.ListVersions(f.ctx, f.reader, "npm-main", f.query("package=left-pad",
		VersionListParams))); got != "internal" {
		t.Errorf("a failed decision: %s", got)
	}
}

func TestGetVersion(t *testing.T) {
	f := packagesFixture(t)
	f.published("npm", "left-pad", "1.3.0", "left-pad-1.3.0.tgz", day(31))
	f.published("npm", "left-pad", "1.3.0", "extra.tgz", day(29))
	f.reports = make([]string, 150)
	for i := range f.reports {
		f.reports[i] = "MAL-" + strconv.Itoa(i)
	}
	f.feed = policy.Feed{Status: policy.FeedListed, ReadAt: start}
	if err := f.st.PutQuarantineFile(f.ctx, store.QuarantineFile{SHA256: strings.Repeat("aa", 32),
		Cause: store.CauseMalware, MovedAt: start}); err != nil {
		t.Fatal(err)
	}
	get := func(raw string) (VersionDetail, error) {
		return f.ops.GetVersion(f.ctx, f.reader, "npm-main", f.query(raw, VersionParams))
	}
	v, err := get("package=left-pad&version=1.3.0")
	if err != nil {
		t.Fatal(err)
	}
	if v.Package != "left-pad" || v.Type != "npm" || !v.Published.Equal(day(30)) || v.FilesTruncated ||
		len(v.Files) != 2 || !v.Feed.Listed || len(v.Feed.Entries) != maxFeedEntries || v.ExemptionID != "" {
		t.Errorf("GetVersion = %+v", v)
	}
	checkVersionFiles(t, v.Files)
	f.feedErr = errDisk
	if v, err := get("package=left-pad&version=1.3.0"); err != nil || v.Feed.Listed || v.Feed.Entries != nil {
		t.Errorf("a feed that fails: %+v, %v", v.Feed, err)
	}
	checkGetVersionRefusals(t, f, get)
}

// checkVersionFiles checks the two files of left-pad 1.3.0: one with a publish time only, one with a hash record
// that is in quarantine.
func checkVersionFiles(t *testing.T, files []FileView) {
	t.Helper()
	extra, tgz := files[0], files[1]
	if extra.Path != "extra.tgz" || extra.HasSize || extra.HashRecord != "" || !extra.Published.Equal(day(29)) ||
		len(extra.Hashes) != 0 {
		t.Errorf("a file with a time only: %+v", extra)
	}
	if tgz.HashRecord != strings.Repeat("aa", 32) || tgz.Size != 10 || !tgz.Quarantined || tgz.Cached ||
		len(tgz.Hashes) != 1 || tgz.Hashes[0].Algorithm != "sha512" {
		t.Errorf("a file with a record: %+v", tgz)
	}
}

// checkGetVersionRefusals checks the problems of GetVersion: unknown versions, bad queries, a caller without the
// scope, and a failed decision.
func checkGetVersionRefusals(t *testing.T, f *fixture, get func(string) (VersionDetail, error)) {
	t.Helper()
	for raw, want := range map[string]string{"package=left-pad&version=9.9.9": "not-found",
		"package=left-pad&version=^1": "not-found", "package=left-pad": "invalid-request",
		"version=1.3.0": "invalid-request", "package=gone&version=1.0.0": "not-found",
		"package=left-pad&version=" + strings.Repeat("1", maxVersion+1): "invalid-request"} {
		if _, err := get(raw); code(err) != want {
			t.Errorf("%.50s: %v, want %s", raw, err, want)
		}
	}
	if _, err := f.ops.GetVersion(f.ctx, f.nobody, "npm-main", f.query("package=x&version=1", VersionParams)); code(err) !=
		"forbidden" {
		t.Errorf("scope: %v", err)
	}
	f.decideErr = errDisk
	if _, err := get("package=left-pad&version=1.3.0"); code(err) != "internal" {
		t.Errorf("a failed decision: %v", err)
	}
}

// TestGetVersionExemption: the exemption in force comes from the config file first, then from the database.
func TestGetVersionExemption(t *testing.T) {
	f := packagesFixture(t)
	get := func() VersionDetail {
		t.Helper()
		v, err := f.ops.GetVersion(f.ctx, f.reader, "npm-main", f.query("package=left-pad&version=1.10.0",
			VersionParams))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	var id int64
	f.write(func(a *store.Agreed) error {
		e, err := a.AddExemption(f.ctx, store.Exemption{Mirror: "npm-main", Type: "npm", Package: "left-pad",
			Version: "1.10.0", Owner: "o", Reason: "r", Expires: start.Add(time.Hour), RequestedBy: "user:1",
			ApprovedBy: "user:1", ApprovedAt: start.Add(-time.Hour)})
		id = e.ID
		return err
	})
	if v := get(); v.ExemptionID != strconv.FormatInt(id, 10) || !v.ExemptionExpires.Equal(start.Add(time.Hour)) {
		t.Errorf("database: %q %v", v.ExemptionID, v.ExemptionExpires)
	}
	f.set(func(s *config.Settings) {
		s.Exemptions = []config.Exemption{{Mirror: "npm-main", Package: "left-pad", Version: "1.10.0", Owner: "o",
			Reason: "r", Expires: start.Add(2 * time.Hour)}}
	})
	if v := get(); !strings.HasPrefix(v.ExemptionID, "f") || !v.ExemptionExpires.Equal(start.Add(2*time.Hour)) {
		t.Errorf("file: %q %v", v.ExemptionID, v.ExemptionExpires)
	}
	_ = f.st.Close()
	if _, err := f.ops.GetVersion(f.ctx, f.reader, "npm-main", f.query("package=left-pad&version=1.10.0",
		VersionParams)); code(err) != "internal" {
		t.Errorf("a closed database: %v", err)
	}
}

func TestGetVersionTruncated(t *testing.T) {
	f := newFixture(t)
	f.write(func(a *store.Agreed) error {
		for i := range maxFiles + 1 {
			r := store.HashRecord{HashKey: store.HashKey{Type: "npm", Package: "big", Version: "1.0.0",
				File: "f" + strconv.Itoa(10000+i)}, Size: 1, FirstSeen: start, Source: store.FromUpstream}
			r.SHA256[0], r.SHA256[1] = byte(i), byte(i>>8)
			if err := a.PutHashRecord(f.ctx, r); err != nil {
				return err
			}
		}
		return nil
	})
	v, err := f.ops.GetVersion(f.ctx, f.reader, "npm-main", f.query("package=big&version=1.0.0", VersionParams))
	if err != nil || len(v.Files) != maxFiles || !v.FilesTruncated || v.Files[0].Path != "f10000" {
		t.Errorf("GetVersion: %d files, truncated %v, %v", len(v.Files), v.FilesTruncated, err)
	}
}

func refs(n int) []VersionRef {
	out := make([]VersionRef, n)
	for i := range out {
		out[i] = VersionRef{Package: "left-pad", Version: "1.3.0"}
	}
	return out
}

func TestCheckVersions(t *testing.T) {
	f := packagesFixture(t)
	f.blocked["1.10.0"] = true
	items := []VersionRef{{"left-pad", "1.3.0"}, {"left-pad", "1.10.0"}, {"left-pad", "9.0.0"}, {"axios", "1.0.0"},
		{"gone", "1.0.0"}, {"left-pad", "2.0.0"}}
	got, err := f.ops.CheckVersions(f.ctx, f.reader, "npm-main", func(dst *[]VersionRef) error {
		*dst = items
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var line []string
	for _, c := range got {
		s := c.Package + "@" + c.Version + "=" + strconv.FormatBool(c.Found)
		if c.Found {
			s += ":" + c.Decision.Code
		}
		line = append(line, s)
	}
	want := "left-pad@1.3.0=true:ok left-pad@1.10.0=true:cooldown-active left-pad@9.0.0=false " +
		"axios@1.0.0=true:ok gone@1.0.0=false left-pad@2.0.0=true:ok"
	if strings.Join(line, " ") != want || f.many != 3 || !got[0].Published.Equal(day(30)) {
		t.Errorf("CheckVersions:\n got %s\nwant %s (many %d)", strings.Join(line, " "), want, f.many)
	}
	for name, c := range map[string]struct {
		items []VersionRef
		want  string
	}{
		"none":         {nil, "invalid-request"},
		"501":          {refs(501), "invalid-request"},
		"no package":   {[]VersionRef{{"", "1"}}, "invalid-request"},
		"long version": {[]VersionRef{{"a", strings.Repeat("1", maxVersion+1)}}, "invalid-request"},
	} {
		_, err := f.ops.CheckVersions(f.ctx, f.reader, "npm-main", func(dst *[]VersionRef) error {
			*dst = c.items
			return nil
		})
		if code(err) != c.want {
			t.Errorf("%s: %v, want %s", name, err, c.want)
		}
	}
	if _, err := f.ops.CheckVersions(f.ctx, f.reader, "npm-main", func(*[]VersionRef) error {
		return errDisk
	}); err != errDisk {
		t.Errorf("a body that fails: %v", err)
	}
	if _, err := f.ops.CheckVersions(f.ctx, f.nobody, "npm-main", nil); code(err) != "forbidden" {
		t.Errorf("scope: %v", err)
	}
	f.decideErr = errDisk
	if _, err := f.ops.CheckVersions(f.ctx, f.reader, "npm-main", func(dst *[]VersionRef) error {
		*dst = refs(1)
		return nil
	}); code(err) != "internal" {
		t.Errorf("a failed decision: %v", err)
	}
	_ = f.st.Close()
	if _, err := f.ops.CheckVersions(f.ctx, f.reader, "npm-main", func(dst *[]VersionRef) error {
		*dst = refs(1)
		return nil
	}); code(err) != "internal" {
		t.Errorf("a closed database: %v", err)
	}
}

// TestCheckVersionsCharge: 500 versions count as 5 requests, so a low rate refuses the second call.
func TestCheckVersionsCharge(t *testing.T) {
	f := packagesFixture(t)
	f.set(func(s *config.Settings) { s.API.RateLimit = 1 })
	call := func() error {
		_, err := f.ops.CheckVersions(f.ctx, f.reader, "npm-main", func(dst *[]VersionRef) error {
			*dst = refs(500)
			return nil
		})
		return err
	}
	if err := call(); err != nil {
		t.Fatalf("first call: %v", err)
	}
	if err := call(); code(err) != "rate-limited" {
		t.Errorf("second call: %v", err)
	}
}

func TestListVersionsClosedDatabase(t *testing.T) {
	f := packagesFixture(t)
	_ = f.st.Close()
	if _, err := f.ops.ListVersions(f.ctx, f.reader, "npm-main", f.query("package=left-pad",
		VersionListParams)); code(err) != "internal" {
		t.Errorf("a closed database: %v", err)
	}
}
