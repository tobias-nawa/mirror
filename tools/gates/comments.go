// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strings"
)

// The comment gate checks the part of the comment rules in AGENTS.md that a program can check. "Explain why, not
// what" and "cite the source of a number" stay review items: no parser can judge them.
var (
	markerRE     = regexp.MustCompile(`\b(TODO|FIXME)\b(\(#\d+\))?`)
	bannerRE     = regexp.MustCompile(`^[=\-*#~_]{3,}$|^[=\-*#~_]{3,}.*[=\-*#~_]{3,}$`)
	directiveRE  = regexp.MustCompile(`^[a-z]+:`)
	shellCodeRE  = regexp.MustCompile(`^(if .*; then|elif .*; then|for .*; do|while .*; do|else|fi|done|esac)$`)
	shellAssign  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=\S*$`)
	trailingHash = regexp.MustCompile(`\s#\s`)
)

const (
	msgMarker = "task marker without an issue: the only form is TODO(#n)"
	msgBanner = "banner comment: a heading in a comment is noise, name the function or split the file"
	msgCode   = "commented-out code: delete it, git keeps the history"
)

// markerMsg reports a task marker that does not name its issue. A marker nobody tracks is never done.
func markerMsg(text string) string {
	for _, m := range markerRE.FindAllStringSubmatch(text, -1) {
		if m[1] != "TODO" || m[2] == "" {
			return msgMarker
		}
	}
	return ""
}

// ownLineMsg checks a comment that stands on a line of its own. content is the text after the comment sign.
func ownLineMsg(content string, isCode func(string) bool) string {
	switch {
	case markerMsg(content) != "":
		return msgMarker
	case bannerRE.MatchString(strings.TrimSpace(content)):
		return msgBanner
	case isCode(content):
		return msgCode
	}
	return ""
}

// gateComments checks Go files through the Go parser and every other source file by its "#" comments.
func gateComments(r *repo) []finding {
	var out []finding
	r.textFiles(func(p string, data []byte) {
		switch {
		case hasExt(p, ".go"):
			out = append(out, goCommentFindings(p, data)...)
		case isSource(p) || hasExt(p, ".yml", ".yaml", ".toml") || bytes.HasPrefix(data, []byte("#!")):
			out = append(out, hashCommentFindings(p, string(data))...)
		}
	})
	return out
}

func goCommentFindings(p string, src []byte) []finding {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, p, src, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return nil // the size gate reports a file that does not parse
	}
	var out []finding
	for _, group := range file.Comments {
		for _, c := range group.List {
			pos := fset.Position(c.Slash)
			ownLine := len(bytes.TrimSpace(src[pos.Offset-pos.Column+1:pos.Offset])) == 0
			for i, text := range strings.Split(c.Text, "\n") {
				content := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(text, "//"), "/*"), "*/")
				msg := markerMsg(content)
				if ownLine {
					msg = ownLineMsg(content, commentedGo)
				}
				if msg != "" {
					out = append(out, finding{p, pos.Line + i, msg})
				}
			}
		}
	}
	return out
}

// commentedGo reports whether a comment is Go code that was commented out: it parses as one statement that does
// something. Prose almost never does. Indented text is a code example in a doc comment and is left alone, and so is
// a directive such as go:build.
func commentedGo(content string) bool {
	if strings.HasPrefix(content, "\t") || strings.HasPrefix(content, "  ") || directiveRE.MatchString(content) {
		return false
	}
	code := strings.TrimSpace(content)
	if strings.HasSuffix(code, "{") {
		code += "}" // the first line of a block: "if x {"
	}
	file, err := parser.ParseFile(token.NewFileSet(), "", "package p\nfunc _() {\n"+code+"\n}", parser.SkipObjectResolution)
	if err != nil {
		return false
	}
	body := file.Decls[0].(*ast.FuncDecl).Body.List
	if len(body) != 1 {
		return false
	}
	switch s := body[0].(type) {
	case *ast.AssignStmt, *ast.IncDecStmt, *ast.DeferStmt, *ast.GoStmt, *ast.DeclStmt,
		*ast.IfStmt, *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt:
		return true
	case *ast.ReturnStmt:
		return len(s.Results) > 0
	case *ast.ExprStmt:
		_, isCall := s.X.(*ast.CallExpr)
		return isCall
	}
	return false
}

// commentedShell finds the shapes of shell code that prose does not have: control flow lines and assignments.
func commentedShell(content string) bool {
	code := strings.TrimSpace(content)
	return shellCodeRE.MatchString(code) || shellAssign.MatchString(code)
}

// hashCommentFindings checks files whose comments start with "#": shell, justfile, YAML, TOML. Only shell-like files
// are checked for commented-out code; a commented YAML key reads like prose.
func hashCommentFindings(p, text string) []finding {
	isCode := func(string) bool { return false }
	if !hasExt(p, ".yml", ".yaml", ".toml") {
		isCode = commentedShell
	}
	var out []finding
	for i, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		msg := ""
		switch {
		case strings.HasPrefix(trimmed, "#!"):
		case strings.HasPrefix(trimmed, "#"):
			msg = ownLineMsg(strings.TrimPrefix(trimmed, "#"), isCode)
		default:
			if loc := trailingHash.FindStringIndex(line); loc != nil {
				msg = markerMsg(line[loc[1]:])
			}
		}
		if msg != "" {
			out = append(out, finding{p, i + 1, msg})
		}
	}
	return out
}
