// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// mavenWorld is a Maven 2 repository with maven-metadata.xml, POMs, jars, and .sha256 files, and Last-Modified
// times, as Maven Central sends them.
type mavenWorld struct{ t *testing.T }

func (w mavenWorld) adapter(*fakeUpstream) ecosystem.Adapter { return newMaven(w.t) }
func (mavenWorld) pkg(short string) string                   { return "org.example:" + short }
func (mavenWorld) version(v string) string                   { return v }

// dir is the path of the artifact of pkg, group and artifact.
func (mavenWorld) dir(pkg string) string {
	group, artifact, _ := strings.Cut(pkg, ":")
	return strings.ReplaceAll(group, ".", "/") + "/" + artifact
}

func (w mavenWorld) meta(pkg string) string { return w.dir(pkg) + "/maven-metadata.xml" }

func (mavenWorld) content(pkg, version, seed string) []byte {
	return []byte("PK jar " + pkg + " " + version + " " + seed)
}

func (w mavenWorld) file(pkg, version string) string {
	_, artifact, _ := strings.Cut(pkg, ":")
	return w.dir(pkg) + "/" + version + "/" + artifact + "-" + version + ".jar"
}

func (w mavenWorld) source(pkg, version string) string { return "/" + w.file(pkg, version) }

func (w mavenWorld) publish(u *fakeUpstream, pkg string, rs []release) {
	group, artifact, _ := strings.Cut(pkg, ":")
	var list strings.Builder
	for _, r := range rs {
		list.WriteString("<version>" + r.version + "</version>")
		jar := w.source(pkg, r.version)
		u.set(jar, r.content, r.published)
		u.set(jar+".sha256", []byte(sha256Hex(r.content)), r.published)
		pom := strings.TrimSuffix(jar, ".jar") + ".pom"
		u.set(pom, []byte("<project/>"), r.published)
	}
	u.set("/"+w.meta(pkg), []byte("<metadata><groupId>"+group+"</groupId><artifactId>"+artifact+
		"</artifactId><versioning><versions>"+list.String()+"</versions></versioning></metadata>"), time.Time{})
}

func TestServiceWithMaven(t *testing.T) {
	t.Parallel()
	runScenarios(t, "maven", mavenWorld{t}, "org.example:corp")
}
