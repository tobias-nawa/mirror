// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/gomod"
	"github.com/tobias-nawa/mirror/internal/ecosystem/npm"
)

// refusalStatus is the status of every code of docs/concepts/04-policy-model.md that refuses a request. A code
// that the document adds without a row here fails TestEveryCodeHasAStatus.
var refusalStatus = map[string]int{
	"not-found":            http.StatusNotFound,
	"upstream-unavailable": http.StatusBadGateway,
	"size-limit":           http.StatusBadGateway,
	"download-mismatch":    http.StatusBadGateway,
	"download-invalid":     http.StatusBadGateway,
	"format-unsupported":   http.StatusBadGateway,
	"no-quorum":            http.StatusServiceUnavailable,
	"policy-unavailable":   http.StatusServiceUnavailable,
	"feed-unavailable":     http.StatusServiceUnavailable,
	"audit-unavailable":    http.StatusServiceUnavailable,
	"auth-unavailable":     http.StatusServiceUnavailable,
	"storage-full":         http.StatusServiceUnavailable,
	"blob-damaged":         http.StatusServiceUnavailable,
	"private-namespace":    http.StatusForbidden,
	"deny-list":            http.StatusForbidden,
	"malware":              http.StatusForbidden,
	"hash-missing":         http.StatusForbidden,
	"hash-mismatch":        http.StatusForbidden,
	"install-script":       http.StatusForbidden,
	"external-source":      http.StatusForbidden,
	"publish-time-missing": http.StatusForbidden,
	"cooldown-active":      http.StatusForbidden,
	"quarantined":          http.StatusForbidden,
	"file-host-refused":    http.StatusForbidden,
}

// documentedCodes returns the codes of the two code tables of 04, without the ones whose decision is serve.
func documentedCodes(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "docs", "concepts", "04-policy-model.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(b), "\n## Reason codes\n")
	if !ok {
		t.Fatal("04 has no section Reason codes")
	}
	rest, _, _ = strings.Cut(rest, "\n## Examples\n")
	var codes []string
	for line := range strings.Lines(rest) {
		cells := strings.Split(line, "|")
		if len(cells) < 4 || !strings.HasPrefix(strings.TrimSpace(cells[1]), "`") {
			continue
		}
		if strings.TrimSpace(cells[2]) == "serve" {
			continue
		}
		codes = append(codes, strings.Trim(strings.TrimSpace(cells[1]), "`"))
	}
	if len(codes) < 20 {
		t.Fatalf("read %d codes from 04: %q", len(codes), codes)
	}
	return codes
}

func TestEveryCodeHasAStatus(t *testing.T) {
	codes := documentedCodes(t)
	for _, c := range codes {
		if _, ok := refusalStatus[c]; !ok {
			t.Errorf("04 names %q, which has no status here", c)
		}
	}
	for c := range refusalStatus {
		if !slices.Contains(codes, c) {
			t.Errorf("%q has a status here and no row in 04", c)
		}
	}
	adapters := map[string]ecosystem.Adapter{"npm": npm.New(), "go": gomod.New(gomod.Options{}),
		"pypi": newPyPI(t), "cargo": newCargo(t), "maven": newMaven(t), "nuget": newNuGet(t),
		"rpm": newRPM(t), "apt": newAPT(t)}
	req := ecosystem.Request{Kind: ecosystem.KindFile, Package: "demo", Version: "1.0.0", Path: "demo"}
	for name, a := range adapters {
		for _, c := range codes {
			if got := a.Refuse(req, c, "the reason").Status; got != refusalStatus[c] {
				t.Errorf("%s: Refuse(%q) has status %d, want %d", name, c, got, refusalStatus[c])
			}
		}
	}
}
