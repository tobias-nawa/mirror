// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package packages

import (
	"strings"
	"testing"
	"time"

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

func TestListPackages(t *testing.T) {
	f := packagesFixture(t)
	for _, c := range []struct{ query, want string }{
		{"", "@corp/tool axios left-pad"},
		{"sort=-name", "left-pad axios @corp/tool"},
		{"prefix=left", "left-pad"},
		{"sort=metadata_fetched_at", "axios @corp/tool left-pad"},
		{"sort=-metadata_fetched_at", "left-pad @corp/tool axios"},
		{"limit=2", "@corp/tool axios next"},
	} {
		got := names(f.ops.ListPackages(f.ctx, f.reader, "npm-main", f.query(c.query, PackageListParams)))
		if got != c.want {
			t.Errorf("%q: %s, want %s", c.query, got, c.want)
		}
	}
	p, err := f.ops.ListPackages(f.ctx, f.reader, "npm-main", f.query("limit=2", PackageListParams))
	if err != nil {
		t.Fatal(err)
	}
	if !p.Items[0].PrivateNamespace || p.Items[1].PrivateNamespace || p.Items[0].Type != "npm" {
		t.Errorf("first page: %+v", p.Items)
	}
	next := f.query("limit=2&cursor="+p.Next, PackageListParams)
	if got := names(f.ops.ListPackages(f.ctx, f.reader, "npm-main", next)); got != "left-pad" {
		t.Errorf("second page: %s", got)
	}
	other := f.query("limit=2&sort=-name&cursor="+p.Next, PackageListParams)
	if got := names(f.ops.ListPackages(f.ctx, f.reader, "npm-main", other)); got != "invalid-request" {
		t.Errorf("a cursor of another sort: %s", got)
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
