// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// module is the module path of go.mod.
const module = "github.com/tobias-nawa/mirror"

// layersDoc holds the table of the layer rules, docs/concepts/06-architecture.md, "Layer rules".
const layersDoc = "../docs/concepts/06-architecture.md"

// layerRow is one row of the table: a key, whether its package is planned, and the keys it may import.
type layerRow struct {
	key     string
	planned bool
	allowed []string
}

var backticked = regexp.MustCompile("`([^`]+)`")

// parseLayers reads the rows of the table under the heading "## Layer rules", up to the first line that is not a
// row. The header and its separator line hold no key in backticks and are left out.
func parseLayers(doc string) ([]layerRow, error) {
	_, after, ok := strings.Cut(doc, "\n## Layer rules\n")
	if !ok {
		return nil, fmt.Errorf("no section Layer rules")
	}
	var rows []layerRow
	inTable := false
	for line := range strings.SplitSeq(after, "\n") {
		if !strings.HasPrefix(line, "|") {
			if inTable {
				break
			}
			continue
		}
		inTable = true
		cells := strings.Split(strings.Trim(line, "|"), "|")
		keys := backticked.FindAllStringSubmatch(cells[0], -1)
		if len(cells) < 2 || len(keys) != 1 {
			continue
		}
		row := layerRow{key: keys[0][1], planned: strings.Contains(cells[0], "(planned)")}
		for _, m := range backticked.FindAllStringSubmatch(cells[1], -1) {
			row.allowed = append(row.allowed, m[1])
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("the section Layer rules has no rows")
	}
	return rows, nil
}

// keyOf returns the key of a package path relative to the root of the repository: the path under internal/, or the
// whole path for one under cmd/.
func keyOf(rel string) string {
	if k, ok := strings.CutPrefix(rel, "internal/"); ok {
		return k
	}
	return rel
}

// matches reports whether row key k covers the package key p: equal, or equal with <type> and <format> standing for
// one directory each.
func matches(k, p string) bool {
	kp, pp := strings.Split(k, "/"), strings.Split(p, "/")
	if len(kp) != len(pp) {
		return false
	}
	for i := range kp {
		if kp[i] != pp[i] && kp[i] != "<type>" && kp[i] != "<format>" {
			return false
		}
	}
	return true
}

// rowOf returns the row that covers package key p: a literal row first, then a row with a pattern.
func rowOf(rows []layerRow, p string) (layerRow, bool) {
	for _, r := range rows {
		if r.key == p {
			return r, true
		}
	}
	for _, r := range rows {
		if matches(r.key, p) {
			return r, true
		}
	}
	return layerRow{}, false
}

// checkImport returns why package key p, covered by row, may not import the package of module path imp, or "" when
// it may. Paths outside the module are the standard library: the module has no dependency.
func checkImport(rows []layerRow, row layerRow, p, imp string) string {
	rel, ok := strings.CutPrefix(imp, module+"/")
	if !ok {
		return ""
	}
	if strings.HasPrefix(rel, "cmd/") && !strings.HasPrefix(p, "cmd/") {
		return "imports " + rel + ": no package under internal/ imports cmd/"
	}
	target := keyOf(rel)
	if target == p {
		return ""
	}
	to, ok := rowOf(rows, target)
	if !ok || !slices.Contains(row.allowed, to.key) {
		return "imports " + target + ", which its row does not name"
	}
	return ""
}

// checkOrder fails for a row that names a key that is not a row above it, so the table has no cycle.
func checkOrder(rows []layerRow) []string {
	var out []string
	for i, r := range rows {
		for _, a := range r.allowed {
			if !slices.ContainsFunc(rows[:i], func(x layerRow) bool { return x.key == a }) {
				out = append(out, fmt.Sprintf("row %s names %s, which is not a row above it", r.key, a))
			}
		}
	}
	return out
}

// goPackages returns the directories under the roots that hold Go files, relative to the repository root, each with
// the import paths of its files that build the binary. Test files are left out; decision 0085 says when they are
// checked.
func goPackages(t *testing.T, root string, dirs ...string) map[string][]string {
	t.Helper()
	pkgs := map[string][]string{}
	for _, d := range dirs {
		err := filepath.WalkDir(filepath.Join(root, d), func(p string, e fs.DirEntry, err error) error {
			switch {
			case err != nil:
				return err
			case e.IsDir() && e.Name() == "testdata":
				return filepath.SkipDir
			case e.IsDir() || !strings.HasSuffix(p, ".go"):
				return nil
			}
			rel, err := filepath.Rel(root, filepath.Dir(p))
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if _, ok := pkgs[rel]; !ok {
				pkgs[rel] = nil
			}
			if strings.HasSuffix(p, "_test.go") {
				return nil
			}
			imps, err := fileImports(p)
			pkgs[rel] = append(pkgs[rel], imps...)
			return err
		})
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	return pkgs
}

func fileImports(file string) ([]string, error) {
	f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, s := range f.Imports {
		p, err := strconv.Unquote(s.Path.Value)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// checkLayers returns every finding of the table rows for the packages pkgs, keyed by their path from the root.
// The directory internal itself holds the tests that need several packages and has no row.
func checkLayers(rows []layerRow, pkgs map[string][]string) []string {
	out := checkOrder(rows)
	used := map[string]bool{}
	for rel, imps := range pkgs {
		if rel == "internal" {
			continue
		}
		p := keyOf(rel)
		r, ok := rowOf(rows, p)
		if !ok {
			out = append(out, rel+" has no row in the table")
			continue
		}
		used[r.key] = true
		for _, imp := range imps {
			if why := checkImport(rows, r, p, imp); why != "" {
				out = append(out, rel+" "+why)
			}
		}
	}
	for _, r := range rows {
		switch {
		case r.planned && used[r.key]:
			out = append(out, "row "+r.key+" is marked (planned), but its directory exists")
		case !r.planned && !used[r.key]:
			out = append(out, "row "+r.key+" has no directory")
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// TestLayers checks the imports of every package under internal/ and cmd/mirror/internal/ against the table of
// docs/concepts/06-architecture.md.
func TestLayers(t *testing.T) {
	doc, err := os.ReadFile(layersDoc)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := parseLayers(string(doc))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range checkLayers(rows, goPackages(t, "..", "internal", path.Join("cmd", "mirror", "internal"))) {
		t.Error(f)
	}
}

// TestLayersFindings checks that each rule of the table makes a finding: an import outside the row, such as a
// command of the host that opens the database, a package without a row, a planned row with a directory, a row
// without one, a row that names a row below it, and an import of cmd/ from internal/.
func TestLayersFindings(t *testing.T) {
	rows := []layerRow{
		{key: "store"},
		{key: "hostcall"},
		{key: "ecosystem"},
		{key: "ecosystem/<type>", allowed: []string{"ecosystem"}},
		{key: "ecosystem/distro", allowed: []string{"ecosystem"}},
		{key: "gone"},
		{key: "later", planned: true, allowed: []string{"store"}},
		{key: "early", allowed: []string{"cmd/mirror/internal/cli"}},
		{key: "cmd/mirror/internal/cli", allowed: []string{"hostcall"}},
	}
	m := module + "/"
	pkgs := map[string][]string{
		"internal":                  {m + "internal/store", m + "cmd/mirror"},
		"internal/store":            {"database/sql", m + "cmd/mirror/internal/cli"},
		"internal/hostcall":         nil,
		"internal/ecosystem":        nil,
		"internal/ecosystem/npm":    {m + "internal/ecosystem"},
		"internal/ecosystem/distro": {m + "internal/ecosystem/npm"},
		"internal/later":            {m + "internal/store"},
		"internal/early":            nil,
		"internal/norow":            nil,
		"cmd/mirror/internal/cli":   {m + "internal/hostcall", m + "internal/store"},
	}
	want := []string{
		"cmd/mirror/internal/cli imports store, which its row does not name",
		"internal/ecosystem/distro imports ecosystem/npm, which its row does not name",
		"internal/norow has no row in the table",
		"internal/store imports cmd/mirror/internal/cli: no package under internal/ imports cmd/",
		"row early names cmd/mirror/internal/cli, which is not a row above it",
		"row gone has no directory",
		"row later is marked (planned), but its directory exists",
	}
	if got := checkLayers(rows, pkgs); !slices.Equal(got, want) {
		t.Errorf("findings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestParseLayers checks the rows that the parser reads and the documents it refuses.
func TestParseLayers(t *testing.T) {
	doc := "# x\n\n## Layer rules\n\nText.\n\n| Package | May import | Why |\n|---|---|---|\n" +
		"| `a` | nothing | |\n| `b` (planned) | `a` | `c` in the reason is no key |\n\n| `z` | `a` | |\n"
	rows, err := parseLayers(doc)
	if err != nil {
		t.Fatal(err)
	}
	want := []layerRow{{key: "a"}, {key: "b", planned: true, allowed: []string{"a"}}}
	if fmt.Sprint(rows) != fmt.Sprint(want) {
		t.Errorf("rows %+v, want %+v", rows, want)
	}
	for _, bad := range []string{"# x\n", "## Layer rules\n\nno table\n"} {
		if _, err := parseLayers(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}
