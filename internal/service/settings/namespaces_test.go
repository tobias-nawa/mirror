// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package settings

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/service"
)

func TestNamespaceLifecycle(t *testing.T) {
	f := newFixture(t)
	n := f.createCorp()
	page, err := f.ops.ListNamespaces(f.ctx, f.read, service.Query{})
	if err != nil || len(page.Items) != 2 || page.Items[0].Namespace != "@file/*" ||
		page.Items[0].ServedBy != "npm-main" || page.Items[0].Source != SourceFile || page.Items[1] != n {
		t.Fatalf("list %+v, %v", page, err)
	}
	f.checkGets(page.Items[0], n)
	served := f.serve(n)
	if err := f.ops.DeleteNamespace(f.ctx, f.policy, "1", []string{served.ETag}); code(err) !=
		service.ProblemPreconditionFailed {
		t.Errorf("a stale ETag: %v", err)
	}
	if err := f.ops.DeleteNamespace(f.ctx, f.policy, "1", []string{n.ETag}); err != nil {
		t.Fatal(err)
	}
	if e := f.lastAudit(); e.Kind != "namespace.remove" {
		t.Errorf("audit %s", e.Kind)
	}
	if got := f.api.Settings().Types["pypi"].PrivateNamespaces; len(got) != 0 {
		t.Errorf("in force after the removal: %v", got)
	}
}

// createCorp declares the namespace corp-* of pypi and checks that it is in force and in the audit log.
func (f *fixture) createCorp() Namespace {
	f.t.Helper()
	n, err := f.ops.CreateNamespace(f.ctx, f.policy, nsBody("pypi", "corp-*"))
	if err != nil {
		f.t.Fatal(err)
	}
	if n.ID != "1" || n.Source != SourceDatabase || n.ServedBy != "" || n.ETag == "" {
		f.t.Errorf("created %+v", n)
	}
	if got := f.api.Settings().Types["pypi"].PrivateNamespaces; !slices.Equal(got, []string{"corp-*"}) {
		f.t.Errorf("in force: %v", got)
	}
	if e := f.lastAudit(); e.Kind != "namespace.add" || !strings.Contains(string(e.Details), "corp-*") {
		f.t.Errorf("audit %s %s", e.Kind, e.Details)
	}
	return n
}

// checkGets reads the namespace of the file and n one by one, and the namespaces of the database of pypi.
func (f *fixture) checkGets(file, n Namespace) {
	f.t.Helper()
	if got, err := f.ops.GetNamespace(f.ctx, f.read, file.ID); err != nil || got != file {
		f.t.Errorf("get of the file namespace %+v, %v", got, err)
	}
	if got, err := f.ops.GetNamespace(f.ctx, f.policy, n.ID); err != nil || got != n {
		f.t.Errorf("get %+v, %v", got, err)
	}
	q, _ := service.ParseQuery("type=pypi&source=database", NamespaceParams...)
	if page, err := f.ops.ListNamespaces(f.ctx, f.read, q); err != nil || len(page.Items) != 1 {
		f.t.Errorf("filtered %+v, %v", page, err)
	}
}

// serve lets pypi-main serve n: a namespace that a mirror serves is not removed. Then the mirror serves it no
// longer, and serve returns n as it was while served.
func (f *fixture) serve(n Namespace) Namespace {
	f.t.Helper()
	t := f.t
	_, err := f.patch(f.all, `{"mirrors.pypi-main.policy.serve_private_namespaces":["corp-*"],`+
		`"mirrors.pypi-main.policy.serve_private_namespaces_reason":"ours",`+
		`"mirrors.pypi-main.policy.serve_private_namespaces_owner":"alice"}`)
	if err != nil {
		t.Fatal(err)
	}
	served, _ := f.ops.GetNamespace(f.ctx, f.read, n.ID)
	if served.ServedBy != "pypi-main" {
		t.Errorf("served %+v", served)
	}
	if err := f.ops.DeleteNamespace(f.ctx, f.policy, "1", []string{served.ETag}); code(err) !=
		service.ProblemWrongState {
		t.Errorf("delete of a served namespace: %v", err)
	}
	if _, err := f.patch(f.all, `{"mirrors.pypi-main.policy.serve_private_namespaces":null,`+
		`"mirrors.pypi-main.policy.serve_private_namespaces_reason":null,`+
		`"mirrors.pypi-main.policy.serve_private_namespaces_owner":null}`); err != nil {
		t.Fatal(err)
	}
	return served
}

func TestNamespaceRefused(t *testing.T) {
	f := newFixture(t)
	if _, err := f.ops.CreateNamespace(f.ctx, f.policy, nsBody("npm", "@a/*")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		typ, ns, want string
	}{
		{"deb", "a", service.ProblemInvalidRequest},
		{"npm", "", service.ProblemInvalidRequest},
		{"npm", strings.Repeat("a", 301), service.ProblemInvalidRequest},
		{"npm", "a b", service.ProblemInvalidRequest},
		{"npm", "a*b", service.ProblemInvalidRequest},
		{"npm", "a\x00", service.ProblemInvalidRequest},
		{"npm", "@file/*", service.ProblemSetInFile},
		{"npm", "@a/*", service.ProblemAlreadyExists},
	} {
		_, err := f.ops.CreateNamespace(f.ctx, f.policy, nsBody(c.typ, c.ns))
		if code(err) != c.want {
			t.Errorf("%s %.20q: %v, want %s", c.typ, c.ns, err, c.want)
		}
	}
	if _, err := f.ops.CreateNamespace(f.ctx, f.policy, nsBody("npm", "@b/*")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ops.CreateNamespace(f.ctx, f.policy, nsBody("npm", "@c/*")); code(err) !=
		service.ProblemTooManyEntries {
		t.Errorf("a third namespace: %v", err)
	}
	if _, err := f.ops.CreateNamespace(f.ctx, f.cache, nsBody("npm", "@d/*")); code(err) != service.ProblemForbidden {
		t.Errorf("without policy.write: %v", err)
	}
	errBody := errors.New("body")
	if _, err := f.ops.CreateNamespace(f.ctx, f.policy, func(*NamespaceRequest) error { return errBody }); !errors.Is(
		err, errBody) {
		t.Errorf("a bad body: %v", err)
	}
}

func TestNamespaceDeleteRefused(t *testing.T) {
	f := newFixture(t)
	if _, err := f.ops.CreateNamespace(f.ctx, f.policy, nsBody("npm", "@a/*")); err != nil {
		t.Fatal(err)
	}
	fileID := fileNamespaces(f.api.Settings())[0].ID
	for _, c := range []struct {
		id, ifMatch, want string
	}{
		{"1", "", service.ProblemPreconditionRequired},
		{"%", `"x"`, service.ProblemInvalidRequest},
		{"0", `"x"`, service.ProblemNotFound},
		{"99", `"x"`, service.ProblemNotFound},
		{"fnope", `"x"`, service.ProblemNotFound},
		{fileID, `"x"`, service.ProblemSetInFile},
	} {
		var values []string
		if c.ifMatch != "" {
			values = []string{c.ifMatch}
		}
		if err := f.ops.DeleteNamespace(f.ctx, f.policy, c.id, values); code(err) != c.want {
			t.Errorf("delete %s: %v, want %s", c.id, err, c.want)
		}
	}
	if err := f.ops.DeleteNamespace(f.ctx, f.cache, "1", []string{`"x"`}); code(err) != service.ProblemForbidden {
		t.Errorf("delete without policy.write: %v", err)
	}
	for _, id := range []string{"%", "fnope", "99"} {
		if _, err := f.ops.GetNamespace(f.ctx, f.read, id); code(err) == "" {
			t.Errorf("get %s: no error", id)
		}
	}
	if _, err := f.ops.GetNamespace(f.ctx, f.cache, "1"); code(err) != service.ProblemForbidden {
		t.Errorf("get without a scope: %v", err)
	}
}

func TestNamespaceListRefused(t *testing.T) {
	f := newFixture(t)
	q, _ := service.ParseQuery("type=deb", NamespaceParams...)
	if _, err := f.ops.ListNamespaces(f.ctx, f.read, q); code(err) != service.ProblemInvalidRequest {
		t.Errorf("list of an unknown type: %v", err)
	}
	q, _ = service.ParseQuery("source=x", NamespaceParams...)
	if _, err := f.ops.ListNamespaces(f.ctx, f.read, q); code(err) != service.ProblemInvalidRequest {
		t.Errorf("list of an unknown source: %v", err)
	}
	q, _ = service.ParseQuery("limit=0", NamespaceParams...)
	if _, err := f.ops.ListNamespaces(f.ctx, f.read, q); code(err) != service.ProblemInvalidRequest {
		t.Errorf("list with limit 0: %v", err)
	}
	if _, err := f.ops.ListNamespaces(f.ctx, f.cache, service.Query{}); code(err) != service.ProblemForbidden {
		t.Errorf("list without a scope: %v", err)
	}
}

func TestNamespacesReadFails(t *testing.T) {
	f := newFixture(t)
	n, err := f.ops.CreateNamespace(f.ctx, f.policy, nsBody("npm", "@a/*"))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.st.Close()
	if _, err := f.ops.ListNamespaces(f.ctx, f.read, service.Query{}); code(err) != service.ProblemInternal {
		t.Errorf("list: %v", err)
	}
	if _, err := f.ops.GetNamespace(f.ctx, f.read, "1"); code(err) != service.ProblemInternal {
		t.Errorf("get: %v", err)
	}
	if _, err := f.ops.CreateNamespace(f.ctx, f.policy, nsBody("npm", "@b/*")); code(err) != service.ProblemInternal {
		t.Errorf("create: %v", err)
	}
	if err := f.ops.DeleteNamespace(f.ctx, f.policy, "1", []string{n.ETag}); code(err) != service.ProblemInternal {
		t.Errorf("delete: %v", err)
	}
}

func TestNamespacePath(t *testing.T) {
	if NamespacePath("2") != "/api/v1/private-namespaces/2" {
		t.Error(NamespacePath("2"))
	}
}
