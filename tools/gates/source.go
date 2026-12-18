// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
)

// Limits of AGENTS.md, "Code gates".
const (
	maxFileLines     = 500
	maxFuncLines     = 80
	maxComplexity    = 15
	maxParams        = 6
	maxNesting       = 5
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

// gateSize enforces the file length for source files, and the four function limits for Go. A reader, human or agent,
// takes in a file of 500 lines and a flat function of 80 lines in one pass; past that, wiring mistakes slip through.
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
		limits := []struct {
			got, limit int
			what, fix  string
		}{
			{fset.Position(fn.End()).Line - start + 1, maxFuncLines, "lines", "split it"},
			{complexity(fn), maxComplexity, "complexity", "split it"},
			{paramCount(fn), maxParams, "parameters", "pass related values as one struct"},
			{nesting(fn), maxNesting, "nesting depth", "return early or move the inner part into a function"},
		}
		for _, l := range limits {
			if l.got > l.limit {
				out = append(out, finding{p, start,
					fmt.Sprintf("func %s: %s %d, limit %d: %s", fn.Name.Name, l.what, l.got, l.limit, l.fix)})
			}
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

// paramCount counts the parameters of a function. The receiver does not count.
func paramCount(fn *ast.FuncDecl) int {
	n := 0
	for _, field := range fn.Type.Params.List {
		n += max(len(field.Names), 1)
	}
	return n
}

// nesting is how deep the control statements of a function nest.
func nesting(fn *ast.FuncDecl) int {
	deepest := 0
	ast.Walk(depthVisitor{0, &deepest}, fn.Body)
	return deepest
}

type depthVisitor struct {
	depth   int
	deepest *int
}

func (v depthVisitor) Visit(node ast.Node) ast.Visitor {
	switch n := node.(type) {
	case *ast.IfStmt:
		v.walkIf(n)
		return nil
	case *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt:
		return v.deeper()
	}
	return v
}

func (v depthVisitor) deeper() depthVisitor {
	inner := depthVisitor{v.depth + 1, v.deepest}
	*v.deepest = max(*v.deepest, inner.depth)
	return inner
}

// walkIf keeps an "else if" on the level of its "if": a chain is one decision, not a staircase.
func (v depthVisitor) walkIf(n *ast.IfStmt) {
	inner := v.deeper()
	if n.Init != nil {
		ast.Walk(inner, n.Init)
	}
	ast.Walk(inner, n.Cond)
	ast.Walk(inner, n.Body)
	switch e := n.Else.(type) {
	case nil:
	case *ast.IfStmt:
		v.walkIf(e)
	default:
		ast.Walk(inner, e)
	}
}
