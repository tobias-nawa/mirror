// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package packages

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
)

// packagesFixture holds left-pad with three versions, axios with one, @corp/tool in a private namespace, and a
// pypi package that npm-main never shows.
func packagesFixture(t *testing.T) *fixture {
	f := newFixture(t)
	f.published("npm", "left-pad", "1.3.0", "", day(30))
	f.published("npm", "left-pad", "1.10.0", "", day(10))
	f.record("npm", "left-pad", "1.3.0", "left-pad-1.3.0.tgz", 0xaa)
	f.sight("npm", "left-pad", "2.0.0")
	f.published("npm", "axios", "1.0.0", "", day(5))
	f.record("npm", "@corp/tool", "1.0.0", "tool-1.0.0.tgz", 0xbb)
	f.published("pypi", "requests", "2.0.0", "", day(1))
	return f
}

func names(p service.Page[PackageView], err error) string {
	if err != nil {
		return code(err)
	}
	var out []string
	for _, v := range p.Items {
		out = append(out, v.Name)
	}
	if p.Next != "" {
		out = append(out, "next")
	}
	return strings.Join(out, " ")
}

// used records that the mirror uses the blob whose sha256 is the byte b, 32 times.
func (f *fixture) used(mirror string, b byte) {
	f.t.Helper()
	sum := strings.Repeat(hex.EncodeToString([]byte{b}), 32)
	if err := f.st.PutBlob(f.ctx, sum, 10, start); err != nil {
		f.t.Fatal(err)
	}
	if err := f.st.PutBlobUse(f.ctx, mirror, sum, start, time.Time{}); err != nil {
		f.t.Fatal(err)
	}
}

// listFixture is packagesFixture with a file of axios, the files of left-pad, @corp/tool, and axios used by
// npm-main, and npm-other, a second mirror of npm, which uses only the file of axios.
func listFixture(t *testing.T) *fixture {
	f := packagesFixture(t)
	f.record("npm", "axios", "1.0.0", "axios-1.0.0.tgz", 0xcc)
	for _, b := range []byte{0xaa, 0xbb, 0xcc} {
		f.used("npm-main", b)
	}
	f.used("npm-other", 0xcc)
	f.set(func(s *config.Settings) {
		s.Mirrors = map[string]*config.Mirror{"npm-main": {Type: "npm"}, "npm-other": {Type: "npm"},
			"pypi-main": {Type: "pypi"}}
	})
	return f
}

// TestListPackages: a mirror lists the packages it fetched a file of, not every package of its type that the node
// holds a record of; the database sorts and pages the list.
func TestListPackages(t *testing.T) {
	f := listFixture(t)
	for _, c := range []struct{ mirror, query, want string }{
		{"npm-main", "", "@corp/tool axios left-pad"},
		{"npm-main", "sort=-name", "left-pad axios @corp/tool"},
		{"npm-main", "prefix=left", "left-pad"},
		{"npm-main", "sort=metadata_fetched_at", "@corp/tool axios left-pad"},
		{"npm-main", "sort=-metadata_fetched_at", "left-pad axios @corp/tool"},
		{"npm-main", "limit=2", "@corp/tool axios next"},
		{"npm-other", "", "axios"},
		{"pypi-main", "", ""},
	} {
		got := names(f.ops.ListPackages(f.ctx, f.reader, c.mirror, f.query(c.query, PackageListParams)))
		if got != c.want {
			t.Errorf("%s %q: %s, want %s", c.mirror, c.query, got, c.want)
		}
	}
	for _, sort := range []string{"", "&sort=-metadata_fetched_at"} {
		p, err := f.ops.ListPackages(f.ctx, f.reader, "npm-main", f.query("limit=2"+sort, PackageListParams))
		if err != nil || len(p.Items) != 2 || p.Next == "" {
			t.Fatalf("first page %q: %+v, %v", sort, p, err)
		}
		next := f.query("limit=2"+sort+"&cursor="+p.Next, PackageListParams)
		if got, want := names(f.ops.ListPackages(f.ctx, f.reader, "npm-main", next)), map[string]string{
			"": "left-pad", "&sort=-metadata_fetched_at": "@corp/tool"}[sort]; got != want {
			t.Errorf("second page %q: %s, want %s", sort, got, want)
		}
	}
	p, err := f.ops.ListPackages(f.ctx, f.reader, "npm-main", f.query("limit=2", PackageListParams))
	if err != nil {
		t.Fatal(err)
	}
	if !p.Items[0].PrivateNamespace || p.Items[1].PrivateNamespace || p.Items[0].Type != "npm" {
		t.Errorf("first page: %+v", p.Items)
	}
	other := f.query("limit=2&sort=-name&cursor="+p.Next, PackageListParams)
	if got := names(f.ops.ListPackages(f.ctx, f.reader, "npm-main", other)); got != "invalid-request" {
		t.Errorf("a cursor of another sort: %s", got)
	}
}

// TestPackageCursors: a cursor whose position the list did not make is invalid-request, never internal.
func TestPackageCursors(t *testing.T) {
	for _, c := range []struct {
		byFetched bool
		key, id   string
	}{
		{false, "", "x"}, {false, "", "0"}, {false, "1", "2"}, {true, "x", "2"}, {true, "-1", "2"},
	} {
		p, err := service.ParseQuery("", "cursor")
		if err != nil {
			t.Fatal(err)
		}
		page, err := p.Page(10, "b")
		if err != nil {
			t.Fatal(err)
		}
		raw := page.Cursor(c.key, c.id)
		q, err := service.ParseQuery("cursor="+raw, "cursor", "limit")
		if err != nil {
			t.Fatal(err)
		}
		page, err = q.Page(10, "b")
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := after(page, c.byFetched); code(err) != "invalid-request" {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

func TestListPackagesRefusals(t *testing.T) {
	f := packagesFixture(t)
	long := strings.Repeat("a", service.MaxNameFilter+1)
	for _, c := range []struct {
		name, mirror, query, want string
		who                       service.APICaller
	}{
		{"scope", "npm-main", "", "forbidden", f.nobody},
		{"unknown mirror", "gone", "", "not-found", f.reader},
		{"long prefix", "npm-main", "prefix=" + long, "invalid-request", f.reader},
		{"sort", "npm-main", "sort=size", "invalid-request", f.reader},
		{"limit", "npm-main", "limit=0", "invalid-request", f.reader},
	} {
		got := names(f.ops.ListPackages(f.ctx, c.who, c.mirror, f.query(c.query, PackageListParams)))
		if got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	_ = f.st.Close()
	if got := names(f.ops.ListPackages(f.ctx, f.reader, "npm-main", f.query("", PackageListParams))); got != "internal" {
		t.Errorf("a closed database: %s", got)
	}
}

func TestGetPackage(t *testing.T) {
	f := packagesFixture(t)
	get := func(raw string) (PackageView, error) {
		return f.ops.GetPackage(f.ctx, f.reader, "npm-main", f.query(raw, PackageParams))
	}
	v, err := get("package=left-pad")
	if err != nil || v.Name != "left-pad" || v.NewestServed != "1.10.0" || v.PrivateNamespace ||
		!v.MetadataFetched.Equal(start.Add(time.Hour)) {
		t.Errorf("GetPackage = %+v, %v", v, err)
	}
	// The newest served version by time is blocked; 2.0.0 has no time, so 1.3.0 is next.
	f.blocked["1.10.0"] = true
	if v, err := get("package=left-pad"); err != nil || v.NewestServed != "1.3.0" {
		t.Errorf("one blocked: %+v, %v", v, err)
	}
	f.blocked["1.3.0"], f.blocked["2.0.0"] = true, true
	if v, err := get("package=left-pad"); err != nil || v.NewestServed != "" {
		t.Errorf("all blocked: %+v, %v", v, err)
	}
	if v, err := get("package=@corp/tool"); err != nil || !v.PrivateNamespace {
		t.Errorf("private: %+v, %v", v, err)
	}
	checkGetPackageRefusals(t, f, get)
}

// checkGetPackageRefusals checks the problems of GetPackage: unknown names, bad queries, a failed decision, and a
// caller without the scope.
func checkGetPackageRefusals(t *testing.T, f *fixture, get func(string) (PackageView, error)) {
	t.Helper()
	for raw, want := range map[string]string{"package=gone": "not-found", "": "invalid-request",
		"package=" + strings.Repeat("a", maxName+1): "invalid-request", "package=Left Pad": "not-found",
		"package=requests": "not-found"} {
		if _, err := get(raw); code(err) != want {
			t.Errorf("%.40s: %v, want %s", raw, err, want)
		}
	}
	f.decideErr = errDisk
	if _, err := get("package=left-pad"); code(err) != "internal" {
		t.Errorf("a failed decision: %v", err)
	}
	if _, err := f.ops.GetPackage(f.ctx, f.nobody, "npm-main", f.query("package=x", PackageParams)); code(err) !=
		"forbidden" {
		t.Errorf("scope: %v", err)
	}
}

// TestNewer: the later publish time wins; equal times go by the natural order.
func TestNewer(t *testing.T) {
	a := &version{key: "1.10.0", published: start}
	b := &version{key: "1.9.0", published: start}
	c := &version{key: "0.1.0", published: start.Add(time.Hour)}
	if !newer(a, b) || newer(b, a) || !newer(c, a) || newer(a, c) {
		t.Error("newer")
	}
}

func TestGetPackageWithoutRules(t *testing.T) {
	f := packagesFixture(t)
	f.set(func(s *settingsAlias) { s.Mirrors = map[string]*mirrorAlias{"oci-main": {Type: "oci"}} })
	if _, err := f.ops.GetPackage(f.ctx, f.reader, "oci-main", f.query("package=x", PackageParams)); code(err) !=
		"not-found" {
		t.Errorf("a type without rules: %v", err)
	}
}
