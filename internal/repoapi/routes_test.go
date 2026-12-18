// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package repoapi

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// allTypes are the package types of docs/use/config-reference.md. The tests route them all, so that a type name
// cannot open a path that belongs to another port.
var allTypes = []string{"go", "pypi", "npm", "oci", "cargo", "maven", "nuget", "rpm", "apt", "apk", "pacman"}

var allMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE", "QUERY"}

func newAllTypes() (*fakeCore, Options) {
	var ads []ecosystem.Adapter
	for _, typ := range allTypes {
		ads = append(ads, &fakeAdapter{typ: typ})
	}
	return &fakeCore{}, Options{Adapters: ads}
}

// TestRouteList is the list of every route of the port: GET and HEAD on /<type>/<mirror>/<path> for each type.
// Every other method on such a path is 405.
func TestRouteList(t *testing.T) {
	core, opts := newAllTypes()
	h := New(core, opts)
	for _, typ := range allTypes {
		for _, m := range allMethods {
			want := 405
			if m == "GET" || m == "HEAD" {
				want = 200
			}
			before := core.count()
			w := do(h, m, "/"+typ+"/main/some/path")
			if w.Code != want {
				t.Errorf("%s /%s/main/some/path: %d, want %d", m, typ, w.Code, want)
			}
			if called := core.count() > before; called != (want == 200) {
				t.Errorf("%s /%s/main/some/path: core called %v", m, typ, called)
			}
		}
	}
}

// TestNoOtherRoutes sends the paths of the user port, the admin port, the metrics port, and the health endpoints
// with every method. Nothing but 404 may answer, and the core is never called. /livez and /readyz are answered by
// internal/server before a request reaches this handler, so here they are 404 too.
func TestNoOtherRoutes(t *testing.T) {
	paths := []string{
		"/", "/api", "/api/", "/api/v1", "/api/v1/mirrors", "/api/v1/users", "/api/v1/tokens", "/api/v1/status",
		"/admin", "/admin/", "/admin/login", "/admin/api/v1/policy", "/admin/users/1",
		"/ui", "/ui/", "/ui/packages", "/ui/login", "/ui/admin/settings",
		"/login", "/logout", "/oidc/callback", "/.well-known/openid-configuration",
		"/livez", "/readyz", "/healthz", "/metrics", "/status", "/debug/pprof/", "/favicon.ico", "/robots.txt",
		"/api/main/x", "/admin/main/x", "/ui/main/x",
	}
	core, opts := newAllTypes()
	h := New(core, opts)
	for _, p := range paths {
		for _, m := range allMethods {
			w := do(h, m, p)
			if w.Code != 404 {
				t.Errorf("%s %s: %d, want 404", m, p, w.Code)
			}
			checkCommon(t, w)
		}
	}
	if core.count() != 0 {
		t.Fatalf("the core was called %d times", core.count())
	}
}

// TestImports holds the row of repoapi in the layer table of docs/concepts/06-architecture.md: it imports only
// ecosystem and the standard library. Test files follow the same row.
func TestImports(t *testing.T) {
	const module = "github.com/tobias-nawa/mirror/"
	allowed := map[string]bool{module + "internal/ecosystem": true}
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no Go files: %v", err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			first, _, _ := strings.Cut(path, "/")
			stdlib := !strings.Contains(first, ".") && path != "C" && path != "unsafe"
			if !stdlib && !allowed[path] {
				t.Errorf("%s imports %s; repoapi may import only ecosystem and the standard library", name, path)
			}
		}
	}
}
