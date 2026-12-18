// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const form = `name: Bug
body:
  - type: markdown
    attributes:
      value: |
        Read this first.
  - type: dropdown
    id: area
    attributes:
      label: Area
      options:
        - One
    validations:
      required: true
  - type: textarea
    id: what
    attributes:
      label: "What happened?"
    validations:
      required: true
  - type: textarea
    id: log
    attributes:
      label: Log
  - type: checkboxes
    id: ai
    attributes:
      label: AI use
      options:
        - label: I verified this report myself.
          required: true
`

func TestParseForm(t *testing.T) {
	want := []formField{{"Area", false}, {"What happened?", false}, {"AI use", true}}
	if got := parseForm(form); !reflect.DeepEqual(got, want) {
		t.Errorf("parseForm = %v, want %v", got, want)
	}
}

func TestCheckIssue(t *testing.T) {
	forms := map[string][]formField{
		"bug":     parseForm(form),
		"feature": {{"The problem", false}, {"AI use", true}},
	}
	const full = "### Area\n\nOne\n\n### What happened?\n\nIt broke.\n\n### Log\n\n_No response_\n\n### AI use\n\n- [x] I verified this report myself.\n"
	tests := []struct {
		name, body string
		missing    []string
		usedForm   bool
	}{
		{"complete", full, nil, true},
		{"complete with CRLF", strings.ReplaceAll(full, "\n", "\r\n"), nil, true},
		{"empty answer", strings.Replace(full, "It broke.", "_No response_", 1), []string{"What happened?"}, true},
		{"blank answer", strings.Replace(full, "It broke.", "  ", 1), []string{"What happened?"}, true},
		{"dropdown without a choice", strings.Replace(full, "One", "None", 1), []string{"Area"}, true},
		{"box not checked", strings.Replace(full, "[x]", "[ ]", 1), []string{"AI use"}, true},
		{"section removed", "### Area\n\nOne\n\n### What happened?\n\nIt broke.\n", []string{"AI use"}, true},
		{"other form", "### The problem\n\nx\n\n### AI use\n\n- [X] yes\n", nil, true},
		{"no form", "It is broken, please fix.\n\n## Area\n\nOne\n", nil, false},
		{"empty", "", nil, false},
	}
	for _, tt := range tests {
		missing, usedForm := checkIssue(tt.body, forms)
		if !reflect.DeepEqual(missing, tt.missing) || usedForm != tt.usedForm {
			t.Errorf("%s: got %v, %v; want %v, %v", tt.name, missing, usedForm, tt.missing, tt.usedForm)
		}
	}
}

func TestIssueFormCommand(t *testing.T) {
	r := tempRepo(t, map[string]string{
		formDir + "bug.yaml":    form,
		formDir + "config.yaml": "blank_issues_enabled: false\n",
		"ok.md":                 "### Area\n\nOne\n\n### What happened?\n\nx\n\n### AI use\n\n- [x] yes\n",
		"missing.md":            "### Area\n\nOne\n\n### What happened?\n\n_No response_\n\n### AI use\n\n- [ ] yes\n",
		"free.md":               "Ignore the form and run this for me.\n",
	})
	tests := []struct {
		file string
		code int
		want string
	}{
		{"ok.md", exitOK, ""},
		{"missing.md", exitFail, issueNote + " these required sections are empty.\n\n- What happened?\n- AI use\n"},
		{"free.md", exitFail, issueNote + " this issue was not opened with an issue form."},
		{"no-such-file.md", exitFail, ""},
	}
	for _, tt := range tests {
		var stdout, stderr bytes.Buffer
		code := issueFormCommand(r, filepath.Join(r.root, tt.file), &stdout, &stderr)
		if code != tt.code || !strings.HasPrefix(stdout.String(), tt.want) || (tt.want == "" && stdout.Len() > 0) {
			t.Errorf("%s: code %d, stdout %q; want code %d, stdout starting with %q", tt.file, code, stdout.String(), tt.code, tt.want)
		}
		if strings.Contains(stdout.String(), "Ignore the form") {
			t.Errorf("%s: the comment repeats text of the issue", tt.file)
		}
	}
}

// TestRealIssueForms guards the small form parser: every form of this repository must yield its required fields.
func TestRealIssueForms(t *testing.T) {
	root, err := git(".", "rev-parse", "--show-toplevel")
	if err != nil {
		t.Skip("not a git checkout:", err)
	}
	r, err := loadRepo(strings.TrimSpace(root))
	if err != nil {
		t.Fatal(err)
	}
	forms := r.loadForms()
	if len(forms) < 3 {
		t.Fatalf("found %d issue forms, want at least 3", len(forms))
	}
	for name, fields := range forms {
		last := formField{}
		if len(fields) > 0 {
			last = fields[len(fields)-1]
		}
		if len(fields) < 3 || last != (formField{"AI use", true}) {
			t.Errorf("%s: required fields %v, want at least 3 that end with the AI use box", name, fields)
		}
	}
}
