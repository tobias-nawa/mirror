// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/npm"
)

// npmWorld is a registry with full package documents and tarballs below the upstream URL.
type npmWorld struct{}

func (npmWorld) adapter(*fakeUpstream) ecosystem.Adapter { return npm.New() }
func (npmWorld) pkg(short string) string                 { return short }
func (npmWorld) version(v string) string                 { return v }
func (npmWorld) meta(pkg string) string                  { return pkg }

func (npmWorld) content(pkg, version, seed string) []byte {
	return []byte("tgz " + pkg + " " + version + " " + seed)
}

func (npmWorld) file(pkg, version string) string {
	return pkg + "/-/" + pkg[strings.LastIndexByte(pkg, '/')+1:] + "-" + version + ".tgz"
}

func (w npmWorld) source(pkg, version string) string { return "/" + w.file(pkg, version) }

func (w npmWorld) publish(u *fakeUpstream, pkg string, rs []release) {
	versions := map[string]any{}
	times := map[string]string{}
	for _, r := range rs {
		v := map[string]any{"name": pkg, "version": r.version, "dist": map[string]any{
			"tarball":   u.URL + w.source(pkg, r.version),
			"integrity": "sha512-" + base64.StdEncoding.EncodeToString(sha512Sum(r.content)),
		}}
		if r.external {
			v["dependencies"] = map[string]string{"left-pad": "git+https://git.example/left-pad.git"}
		}
		versions[r.version] = v
		times[r.version] = r.published.UTC().Format("2006-01-02T15:04:05.000Z")
		u.set(w.source(pkg, r.version), r.content, time.Time{})
	}
	doc, err := json.Marshal(map[string]any{"name": pkg, "versions": versions, "time": times})
	if err != nil {
		panic(err)
	}
	u.set("/"+pkg, doc, time.Time{})
}

func TestServiceWithNPM(t *testing.T) {
	t.Parallel()
	runScenarios(t, "npm", npmWorld{}, "corp")
	t.Run("external source", func(t *testing.T) {
		e := newE2E(t, "npm", npmWorld{}, nil)
		w := npmWorld{}
		w.publish(e.up, "demo", []release{
			{"1.0.0", old, w.content("demo", "1.0.0", "a"), false},
			{"1.1.0", old, w.content("demo", "1.1.0", "b"), true},
		})
		body := e.want("demo", http.StatusOK, "1.0.0")
		if strings.Contains(body, `"1.1.0"`) {
			t.Errorf("the document lists the version with an external source")
		}
		e.want(w.file("demo", "1.1.0"), http.StatusForbidden, "external-source")
	})
}
