// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const releasePkg = "github.com/tobias-nawa/mirror/internal/release"

// testKeyNames are the names of the package release that take keys from the caller. Only tests use them: the
// program checks a release against the keys compiled into it (docs/concepts/15-updates.md, Keys).
var testKeyNames = map[string]bool{"CheckWith": true, "Keys": true}

// skipDirs are the folders TestOnlyBuiltInReleaseKeys does not read: the package release with its test helpers,
// and the folders that hold no source of the program.
var skipDirs = map[string]bool{"../internal/release": true, "../work": true, "../.git": true, "../.claude": true}

// TestOnlyBuiltInReleaseKeys fails when a file of the program outside internal/release names release.CheckWith or
// release.Keys: a key from anywhere but the binary would let another signer pass.
func TestOnlyBuiltInReleaseKeys(t *testing.T) {
	var found []string
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && skipDirs[filepath.ToSlash(path)] || d.IsDir() && d.Name() == "testdata" {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		found = append(found, keyUses(t, path)...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range found {
		t.Errorf("%s: only tests may pass release keys; the program uses release.Check", f)
	}
}

// keyUses returns the places in a file where it names CheckWith or Keys of the package release, under any import
// name.
func keyUses(t *testing.T, path string) []string {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, imp := range file.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil || p != releasePkg {
			continue
		}
		name := "release"
		if imp.Name != nil {
			name = imp.Name.Name
		}
		names[name] = true
	}
	var out []string
	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if x, ok := sel.X.(*ast.Ident); ok && names[x.Name] && testKeyNames[sel.Sel.Name] {
			out = append(out, fset.Position(sel.Pos()).String())
		}
		return true
	})
	return out
}

// TestKeyUsesFindsAUse checks the check itself on a file that calls CheckWith under another import name.
func TestKeyUsesFindsAUse(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x.go")
	src := "package x\n\nimport r \"" + releasePkg + "\"\n\nvar k = r.Keys{}\n\nvar f = r.CheckWith\n\nvar g = r.Check\n"
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := keyUses(t, path); len(got) != 2 {
		t.Errorf("found %v, want the two uses", got)
	}
}
