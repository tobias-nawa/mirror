// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
)

// Limits of AGENTS.md, "Code gates".
const (
	maxFileLines     = 500
	maxFuncLines     = 80
	maxComplexity    = 15
	headerSearchSpan = 6 // the header sits in the first lines, after a shebang or a build tag
)

const (
	headerCopyright = "Copyright the mirror contributors."
	headerLicense   = "SPDX-License-Identifier: MIT"
)

// needsHeader names the file types that have a comment syntax and hold first-party source or configuration.
func needsHeader(p string) bool {
	return hasExt(p, ".go", ".sh", ".bash", ".ps1", ".yml", ".yaml", ".toml") || isJustfile(p)
}

// gateSPDX requires the copyright and license header near the top of every source file.
func gateSPDX(r *repo) []finding {
	var out []finding
	r.textFiles(func(p string, data []byte) {
		if !needsHeader(p) {
			return
		}
		head := strings.Join(firstLines(string(data), headerSearchSpan), "\n")
		if !strings.Contains(head, headerCopyright) || !strings.Contains(head, headerLicense) {
			out = append(out, finding{p, 1, fmt.Sprintf("missing header %q and %q", headerCopyright, headerLicense)})
		}
	})
	return out
}

func firstLines(s string, n int) []string {
	lines := strings.SplitN(s, "\n", n+1)
	if len(lines) > n {
		lines = lines[:n]
	}
	return lines
}

func isSource(p string) bool {
	return hasExt(p, ".go", ".sh", ".bash", ".ps1") || isJustfile(p)
}

// gateSize enforces the file length for source files, and the function length and complexity for Go.
func gateSize(r *repo) []finding {
	var out []finding
	r.textFiles(func(p string, data []byte) {
		if !isSource(p) {
			return
		}
		if n := strings.Count(string(data), "\n"); n > maxFileLines {
			out = append(out, finding{p, 0, fmt.Sprintf("%d lines, limit %d: split the file", n, maxFileLines)})
		}
		if hasExt(p, ".go") {
			out = append(out, goFuncFindings(p, data)...)
		}
	})
	return out
}

func goFuncFindings(p string, src []byte) []finding {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, p, src, parser.SkipObjectResolution)
	if err != nil {
		return []finding{{p, 0, "does not parse: " + err.Error()}}
	}
	var out []finding
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		start := fset.Position(fn.Pos()).Line
		if n := fset.Position(fn.End()).Line - start + 1; n > maxFuncLines {
			out = append(out, finding{p, start, fmt.Sprintf("func %s has %d lines, limit %d", fn.Name.Name, n, maxFuncLines)})
		}
		if c := complexity(fn); c > maxComplexity {
			out = append(out, finding{p, start, fmt.Sprintf("func %s has complexity %d, limit %d", fn.Name.Name, c, maxComplexity)})
		}
	}
	return out
}

// complexity is the cyclomatic complexity: one, plus one for every branch point.
func complexity(fn *ast.FuncDecl) int {
	n := 1
	ast.Inspect(fn, func(node ast.Node) bool {
		switch x := node.(type) {
		case *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt:
			n++
		case *ast.CaseClause:
			if x.List != nil {
				n++
			}
		case *ast.CommClause:
			if x.Comm != nil {
				n++
			}
		case *ast.BinaryExpr:
			if x.Op == token.LAND || x.Op == token.LOR {
				n++
			}
		}
		return true
	})
	return n
}

// gateTree keeps the tree portable: no symlinks (git checks them out as text files on Windows without developer
// mode) and no two paths that differ only in case (they collide on Windows and macOS).
func gateTree(r *repo) []finding {
	var out []finding
	lower := map[string]string{}
	for _, p := range r.files {
		if r.modes[p] == "120000" || isSymlink(r.root, p) {
			out = append(out, finding{p, 0, "symlink: copy the file instead"})
		}
		key := strings.ToLower(p)
		if other, ok := lower[key]; ok {
			out = append(out, finding{p, 0, "differs only in case from " + other})
		}
		lower[key] = p
	}
	return out
}

func isSymlink(root, p string) bool {
	info, err := os.Lstat(filepath.Join(root, filepath.FromSlash(p)))
	return err == nil && info.Mode()&os.ModeSymlink != 0
}
