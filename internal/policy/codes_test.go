// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// The specification of this package. The test reads it from the repository, so the constants and the examples
// cannot drift from it.
var policyModel = filepath.Join("..", "..", "docs", "concepts", "04-policy-model.md")

func readPolicyModel(t testing.TB) string {
	t.Helper()
	data, err := os.ReadFile(policyModel)
	if err != nil {
		t.Fatalf("read the policy model: %v", err)
	}
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

// section returns the text from the heading to the next heading of any level.
func section(t testing.TB, doc, heading string) string {
	t.Helper()
	start := strings.Index(doc, "\n"+heading+"\n")
	if start < 0 {
		t.Fatalf("the policy model has no heading %q", heading)
	}
	rest := doc[start+len(heading)+2:]
	if end := strings.Index(rest, "\n#"); end >= 0 {
		rest = rest[:end]
	}
	return rest
}

// tableRows returns the cells of the table whose header line starts with header, without backticks.
func tableRows(text, header string) [][]string {
	var rows [][]string
	inTable := false
	for _, line := range strings.Split(text, "\n") {
		switch {
		case strings.HasPrefix(line, header):
			inTable = true
		case inTable && strings.HasPrefix(line, "|---"):
		case inTable && strings.HasPrefix(line, "|"):
			var cells []string
			for _, c := range strings.Split(strings.Trim(line, "|"), "|") {
				cells = append(cells, strings.Trim(strings.TrimSpace(c), "`"))
			}
			rows = append(rows, cells)
		default:
			inTable = false
		}
	}
	return rows
}

// codeRow is one row of the reason code table: the action and the numbers of the checks that can give the code.
type codeRow struct {
	code   Code
	action Action
	checks map[int]bool
}

var (
	codeTableOnce sync.Once
	codeTable     []codeRow
)

func parseCheckCell(cell string) map[int]bool {
	checks := map[int]bool{}
	low := 10
	for _, f := range strings.FieldsFunc(cell, func(r rune) bool { return r < '0' || r > '9' }) {
		n, err := strconv.Atoi(f)
		if err == nil {
			checks[n] = true
			low = min(low, n)
		}
	}
	// "3, then every later check": malware-release keeps the number of the check that ends the walk.
	if strings.Contains(cell, "every later check") {
		for n := low; n <= 9; n++ {
			checks[n] = true
		}
	}
	return checks
}

func parseAction(cell string) Action {
	switch {
	case strings.HasPrefix(cell, "serve"):
		return ActionServe
	case strings.HasPrefix(cell, "block"):
		return ActionBlock
	}
	return ActionNone
}

func reasonCodeTable(t testing.TB) []codeRow {
	t.Helper()
	codeTableOnce.Do(func() {
		for _, row := range tableRows(section(t, readPolicyModel(t), "## Reason codes"), "| Code | Decision |") {
			codeTable = append(codeTable, codeRow{Code(row[0]), parseAction(row[1]), parseCheckCell(row[2])})
		}
	})
	if len(codeTable) == 0 {
		t.Fatal("the policy model has no reason code table")
	}
	return codeTable
}

func TestCodesMatchTheDocument(t *testing.T) {
	table := reasonCodeTable(t)
	codes := Codes()
	if len(table) != len(codes) {
		t.Fatalf("the document has %d codes, Codes returns %d", len(table), len(codes))
	}
	for i, row := range table {
		if codes[i] != row.code {
			t.Errorf("code %d = %q, the document has %q", i+1, codes[i], row.code)
		}
		if row.action == ActionServe != serveCodes[row.code] {
			t.Errorf("code %q: the document says %v, serveCodes disagrees", row.code, row.action)
		}
	}
}

// serveCodes are the codes of a serve decision. The fuzz target uses it without reading the document; the test
// above holds it equal to the table.
var serveCodes = map[Code]bool{
	CodeOK: true, CodeAllowList: true, CodeExemption: true, CodeMalwareRelease: true, CodeDryRun: true,
}

// checkAgainstTable fails when a decision has a code, an action, or a check number that the table does not give.
func checkAgainstTable(t *testing.T, d Decision) {
	t.Helper()
	for _, row := range reasonCodeTable(t) {
		if row.code != d.Code {
			continue
		}
		if row.action != d.Action {
			t.Errorf("code %q has action %v, the table says %v", d.Code, d.Action, row.action)
		}
		if !row.checks[d.Check] {
			t.Errorf("code %q from check %d, the table names checks %v", d.Code, d.Check, row.checks)
		}
		return
	}
	t.Errorf("code %q is not in the table", d.Code)
}

func TestActionString(t *testing.T) {
	tests := []struct {
		action Action
		want   string
	}{{ActionNone, "none"}, {ActionBlock, "block"}, {ActionServe, "serve"}, {Action(9), "none"}}
	for _, tt := range tests {
		if got := tt.action.String(); got != tt.want {
			t.Errorf("Action(%d).String() = %q, want %q", tt.action, got, tt.want)
		}
	}
}
