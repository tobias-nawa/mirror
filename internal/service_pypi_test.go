// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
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
	t.Parallel()
	runScenarios(t, "pypi", pypiWorld{t}, "corp")
}

// TestServiceWithPyPIFileHosts serves a file from the PyPI file host of pypi.org and refuses one from another host
// (decision 0045). The fake upstream answers for every host, as files.pythonhosted.org would.
func TestServiceWithPyPIFileHosts(t *testing.T) {
	t.Parallel()
	w := pypiWorld{t}
	e := newE2E(t, "pypi", w, func(s *config.Settings) { s.Mirrors["main"].Upstream = "https://pypi.org/simple/" })
	old := e2eNow.Add(-30 * 24 * time.Hour)
	good, bad := []byte("from the file host"), []byte("from elsewhere")
	doc, err := json.Marshal(map[string]any{"meta": map[string]string{"api-version": "1.1"}, "name": "demo",
		"files": []map[string]any{
			pypiEntry("demo-1.0.tar.gz", "https://files.pythonhosted.org/packages/demo-1.0.tar.gz", good, old),
			pypiEntry("demo-1.1.tar.gz", "https://files.attacker.example/packages/demo-1.1.tar.gz", bad, old),
		}})
	if err != nil {
		t.Fatal(err)
	}
	e.up.set("/simple/demo/", doc, time.Time{})
	e.up.set("/packages/demo-1.0.tar.gz", good, time.Time{})
	e.up.set("/packages/demo-1.1.tar.gz", bad, time.Time{})
	list := e.want(w.meta("demo"), http.StatusOK, "demo-1.0.tar.gz")
	if strings.Contains(list, "demo-1.1.tar.gz") {
		t.Errorf("the list names the file on a refused host: %q", list)
	}
	e.want(w.file("demo", "1.0"), http.StatusOK, string(good))
	e.want(w.file("demo", "1.1"), http.StatusForbidden, "file-host-refused")
	if e.up.count("/packages/demo-1.1.tar.gz") != 0 {
		t.Error("mirror fetched the file on a refused host")
	}
	if !e.auditHas(audit.PackageBlock, "file-host-refused", "demo") {
		t.Error("no audit entry for the refused file")
	}
}

// pypiEntry is one file of a JSON project page (PEP 691).
func pypiEntry(name, url string, content []byte, published time.Time) map[string]any {
	return map[string]any{"filename": name, "url": url, "hashes": map[string]string{"sha256": sha256Hex(content)},
		"upload-time": published.UTC().Format("2006-01-02T15:04:05.000000Z"), "size": len(content)}
}
