// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// logBuffer collects the log lines of a core. A download runs detached from its request, so writes can overlap.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestHashMismatchLogsAtError checks the level of the alert hash-mismatch: it is critical, and a critical alert
// logs at error (docs/concepts/12-alerts-and-metrics.md, Severities).
func TestHashMismatchLogsAtError(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	logs := &logBuffer{}
	e.core.logger = slog.New(slog.NewTextHandler(logs, nil))
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "first"}}})
	status, body := e.get("file/demo@1.0/a.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "second"}}})
	status, body = e.get("file/demo@1.0/a.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, codeHashMismatch)
	var found bool
	for line := range strings.Lines(logs.String()) {
		if strings.Contains(line, "alert="+codeHashMismatch) {
			found = true
			if !strings.Contains(line, "level=ERROR") {
				t.Errorf("alert line %q, want level ERROR", line)
			}
		}
	}
	if !found {
		t.Errorf("no alert line in %q", logs.String())
	}
}
