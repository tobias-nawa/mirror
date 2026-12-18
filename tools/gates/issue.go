// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

const (
	formDir = ".github/ISSUE_TEMPLATE/"
	// issueNote is the fixed first line of the comment, so the workflow finds its own comment again.
	issueNote = "Issue form check:"
)

// formField is one input of an issue form that must be filled in.
type formField struct {
	label    string
	checkbox bool
}

// parseForm reads the required fields of an issue form. The standard library has no YAML parser, so this reads only
// the three keys the forms of this repository use (type, label, required), one per line. A test runs it on the real
// forms, so a form this cannot read fails the tests.
func parseForm(text string) []formField {
	var fields []formField
	var cur formField
	required, open := false, false
	flush := func() {
		if open && required && cur.label != "" {
			fields = append(fields, cur)
		}
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "- type:"):
			flush()
			kind := strings.TrimSpace(strings.TrimPrefix(line, "- type:"))
			cur, required, open = formField{checkbox: kind == "checkboxes"}, false, true
		case strings.HasPrefix(line, "label:") && cur.label == "":
			cur.label = strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "label:")), `"'`)
		case line == "required: true":
			required = true
		}
	}
	flush()
	return fields
}

// issueSections splits the text of an issue into the sections GitHub writes for a form: "### Label" and the answer.
func issueSections(body string) map[string]string {
	sections := map[string]string{}
	label := ""
	for _, line := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		if rest, ok := strings.CutPrefix(line, "### "); ok {
			label = strings.TrimSpace(rest)
			sections[label] = ""
			continue
		}
		if label != "" {
			sections[label] += line + "\n"
		}
	}
	return sections
}

// answered reports whether a section has an answer. GitHub writes "_No response_" for an empty field and "None" for a
// dropdown without a choice.
func answered(f formField, text string) bool {
	text = strings.TrimSpace(text)
	if f.checkbox {
		return strings.Contains(text, "- [x] ") || strings.Contains(text, "- [X] ")
	}
	return text != "" && text != "_No response_" && text != "None"
}

// checkIssue compares the text of an issue with the forms. The text is outsider input: it is only compared, and the
// result names labels of the forms, never text of the issue. usedForm is false when no form matches at all.
func checkIssue(body string, forms map[string][]formField) (missing []string, usedForm bool) {
	sections := issueSections(body)
	names := make([]string, 0, len(forms))
	for name := range forms {
		names = append(names, name)
	}
	sort.Strings(names)
	best, bestHits := "", 0
	for _, name := range names {
		hits := 0
		for _, f := range forms[name] {
			if _, ok := sections[f.label]; ok {
				hits++
			}
		}
		if hits > bestHits {
			best, bestHits = name, hits
		}
	}
	if best == "" {
		return nil, false
	}
	for _, f := range forms[best] {
		if !answered(f, sections[f.label]) {
			missing = append(missing, f.label)
		}
	}
	return missing, true
}

// loadForms reads the issue forms of the repository. config.yaml is the chooser, not a form.
func (r *repo) loadForms() map[string][]formField {
	forms := map[string][]formField{}
	for _, p := range r.files {
		if !strings.HasPrefix(p, formDir) || !hasExt(p, ".yml", ".yaml") || strings.HasPrefix(p, formDir+"config.") {
			continue
		}
		if data, err := r.read(p); err == nil {
			forms[p] = parseForm(string(data))
		}
	}
	return forms
}

// issueFormCommand checks the issue text in a file. When the form is incomplete it prints the comment for the
// reporter and returns exitFail; an error prints nothing to stdout, so the caller can tell the two apart.
func issueFormCommand(r *repo, file string, stdout, stderr io.Writer) int {
	data, err := os.ReadFile(file)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitFail
	}
	forms := r.loadForms()
	if len(forms) == 0 {
		fmt.Fprintln(stderr, "no issue forms in "+formDir)
		return exitFail
	}
	missing, usedForm := checkIssue(string(data), forms)
	switch {
	case !usedForm:
		fmt.Fprintf(stdout, "%s this issue was not opened with an issue form.\n\n"+
			"Please edit it so that it has the sections of one of the forms in `%s`, or open it again with "+
			"\"New issue\". This check runs again on every edit.\n", issueNote, formDir)
	case len(missing) > 0:
		fmt.Fprintf(stdout, "%s these required sections are empty.\n\n", issueNote)
		for _, label := range missing {
			fmt.Fprintf(stdout, "- %s\n", label)
		}
		fmt.Fprint(stdout, "\nPlease edit the issue and fill them in. This check runs again on every edit.\n")
	default:
		return exitOK
	}
	return exitFail
}
