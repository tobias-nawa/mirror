// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/upstream"
)

// TestUnknownLengthIsNamed refuses a metadata document and a file whose upstream response the upstream client
// refused for its unknown length (issue #204): the client gets upstream-unavailable with a message that names the
// cause, and the log has a line of its own for the operator, without the text of the error.
func TestUnknownLengthIsNamed(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	var logged bytes.Buffer
	e.core.logger = slog.New(slog.NewTextHandler(&logged, nil))
	m := *e.core.state.Load().mirrors["main"]
	m.doer = doerFunc(func(*http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("text from the upstream: %w", upstream.ErrUnknownLength)
	})
	r := &request{c: e.core, m: &m, a: e.adapter, req: ecosystem.Request{Package: "demo"}, now: testNow}
	steps := map[string]func() (code, msg string){
		"metadata": func() (string, string) {
			_, ans, _ := r.fetchMetadata(t.Context())
			return ans.Code, ans.Message
		},
		"file": func() (string, string) {
			vf := &versionFacts{v: ecosystem.Version{Package: "demo", Version: "1.0"}}
			ff := &fileFacts{f: ecosystem.File{Path: "demo-1.0.tar.gz", Source: "files/demo-1.0.tar.gz",
				Hashes: []ecosystem.Hash{{Algorithm: algSHA256, Value: strings.Repeat("0", 64)}}}}
			out := r.download(t.Context(), vf, ff)
			if out.fail == nil {
				return "", ""
			}
			return out.fail.code, out.fail.msg
		},
	}
	for name, step := range steps {
		t.Run(name, func(t *testing.T) {
			logged.Reset()
			if code, msg := step(); code != ecosystem.CodeUpstreamUnavailable || msg != msgUnknownLength {
				t.Errorf("answer %s %q, want %s %q", code, msg, ecosystem.CodeUpstreamUnavailable, msgUnknownLength)
			}
			log := logged.String()
			if strings.Count(log, "\n") != 1 || !strings.Contains(log, `msg="`+msgUnknownLength+`"`) ||
				strings.Contains(log, "text from the upstream") {
				t.Errorf("log %q, want one line %q without the error", log, msgUnknownLength)
			}
		})
	}
}
