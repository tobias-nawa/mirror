// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// pypiWorld is an index with JSON project pages (PEP 691) and files on another path of the same host.
type pypiWorld struct{ t *testing.T }

func (w pypiWorld) adapter(*fakeUpstream) ecosystem.Adapter { return newPyPI(w.t) }
func (pypiWorld) pkg(short string) string                   { return short }
func (pypiWorld) version(v string) string                   { return v }
func (pypiWorld) meta(pkg string) string                    { return "simple/" + pkg + "/" }

func (pypiWorld) content(pkg, version, seed string) []byte {
	return []byte("sdist " + pkg + " " + version + " " + seed)
}

func (pypiWorld) file(pkg, version string) string {
	return "files/" + pkg + "/" + pkg + "-" + version + ".tar.gz"
}

func (pypiWorld) source(pkg, version string) string {
	return "/packages/" + pkg + "-" + version + ".tar.gz"
}

func (w pypiWorld) publish(u *fakeUpstream, pkg string, rs []release) {
	files := make([]map[string]any, 0, len(rs))
	for _, r := range rs {
		files = append(files, map[string]any{
			"filename":    pkg + "-" + r.version + ".tar.gz",
			"url":         u.URL + w.source(pkg, r.version),
			"hashes":      map[string]string{"sha256": sha256Hex(r.content)},
			"upload-time": r.published.UTC().Format("2006-01-02T15:04:05.000000Z"),
			"size":        len(r.content),
		})
		u.set(w.source(pkg, r.version), r.content, time.Time{})
	}
	doc, err := json.Marshal(map[string]any{"meta": map[string]string{"api-version": "1.1"}, "name": pkg,
		"files": files})
	if err != nil {
		panic(err)
	}
	u.set("/simple/"+pkg+"/", doc, time.Time{})
}

func TestServiceWithPyPI(t *testing.T) {
	runScenarios(t, "pypi", pypiWorld{t}, "corp")
}
