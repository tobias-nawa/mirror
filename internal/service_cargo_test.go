// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// cargoWorld is a sparse index whose config.json sends the downloads to /dl/ of the same host.
type cargoWorld struct{ t *testing.T }

func (w cargoWorld) adapter(*fakeUpstream) ecosystem.Adapter { return newCargo(w.t) }
func (cargoWorld) pkg(short string) string                   { return short }
func (cargoWorld) version(v string) string                   { return v }

// meta is the index path of a name of four characters (registry-index.html, "Index files").
func (cargoWorld) meta(pkg string) string { return pkg[:2] + "/" + pkg[2:4] + "/" + pkg }

func (cargoWorld) content(pkg, version, seed string) []byte {
	return []byte("crate " + pkg + " " + version + " " + seed)
}

func (cargoWorld) file(pkg, version string) string {
	return "crates/" + pkg + "/" + version + "/download"
}

func (cargoWorld) source(pkg, version string) string {
	return "/dl/" + pkg + "/" + version + "/download"
}

func (w cargoWorld) publish(u *fakeUpstream, pkg string, rs []release) {
	var index bytes.Buffer
	for _, r := range rs {
		deps := []map[string]any{}
		if r.external {
			deps = append(deps, map[string]any{"name": "other", "req": "^1", "features": []string{},
				"optional": false, "default_features": true, "target": nil, "kind": "normal",
				"registry": "https://other.example/index"})
		}
		line, err := json.Marshal(map[string]any{"name": pkg, "vers": r.version, "deps": deps,
			"cksum": sha256Hex(r.content), "features": map[string]any{}, "yanked": false,
			"pubtime": r.published.UTC().Format("2006-01-02T15:04:05Z")})
		if err != nil {
			panic(err)
		}
		index.Write(line)
		index.WriteByte('\n')
		u.set(w.source(pkg, r.version), r.content, time.Time{})
	}
	u.set("/"+w.meta(pkg), index.Bytes(), time.Time{})
	u.set("/config.json", []byte(`{"dl":"`+u.URL+`/dl"}`), time.Time{})
}

func TestServiceWithCargo(t *testing.T) {
	t.Parallel()
	runScenarios(t, "cargo", cargoWorld{t}, "corp")
	t.Run("external source", func(t *testing.T) {
		w := cargoWorld{t}
		e := newE2E(t, "cargo", w, nil)
		w.publish(e.up, "demo", []release{
			{"1.0.0", old, w.content("demo", "1.0.0", "a"), false},
			{"1.1.0", old, w.content("demo", "1.1.0", "b"), true},
		})
		body := e.want(w.meta("demo"), http.StatusOK, "1.0.0")
		if strings.Contains(body, `"1.1.0"`) {
			t.Errorf("the index lists the version with an external source")
		}
		e.want(w.file("demo", "1.1.0"), http.StatusForbidden, "external-source")
	})
}
