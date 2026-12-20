// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package maven

import (
	"errors"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

func TestNew(t *testing.T) {
	for _, opts := range []Options{{}, {Normalize: testNormalize, VersionKey: testKey},
		{Normalize: testNormalize, Compare: testCompare}, {VersionKey: testKey, Compare: testCompare}} {
		if _, err := New(opts); err == nil {
			t.Errorf("New(%+v) took options without a rule", opts)
		}
	}
	a := newAdapter(t)
	if a.Type() != "maven" || !a.Rewrites() {
		t.Errorf("Type() = %q, Rewrites() = %v", a.Type(), a.Rewrites())
	}
}

func TestParse(t *testing.T) {
	a := newAdapter(t)
	tests := []struct {
		path    string
		kind    ecosystem.Kind
		pkg     string
		version string
		form    string
	}{
		{guavaDir + "maven-metadata.xml", ecosystem.KindMetadata, "com.google.guava:guava", "", MediaXML},
		{guavaDir + "maven-metadata.xml.sha1", ecosystem.KindMetadata, "com.google.guava:guava", "", MediaText},
		{guavaDir + "maven-metadata.xml.sha512", ecosystem.KindMetadata, "com.google.guava:guava", "", MediaText},
		{"junit/junit/maven-metadata.xml.md5", ecosystem.KindMetadata, "junit:junit", "", MediaText},
		{guavaJar, ecosystem.KindFile, "com.google.guava:guava", "33.4.0-jre", ""},
		{guavaJar + ".sha256", ecosystem.KindMetadata, "com.google.guava:guava", "33.4.0-jre", MediaText},
		{guavaDir + "33.4.0-jre/guava-33.4.0-jre.pom", ecosystem.KindFile, "com.google.guava:guava", "33.4.0-jre", ""},
		{guavaDir + "33.4.0-jre/guava-33.4.0-jre-sources.jar", ecosystem.KindFile, "com.google.guava:guava",
			"33.4.0-jre", ""},
		{guavaDir + "33.4.0-jre/guava-33.4.0-jre.jar.asc", ecosystem.KindFile, "com.google.guava:guava",
			"33.4.0-jre", ""},
		{"org/example/lib/1.0/lib-1.0-dist.tar.gz", ecosystem.KindFile, "org.example:lib", "1.0", ""},
		{"org/example/lib.core/1.0+b_1/lib.core-1.0+b_1.module", ecosystem.KindFile, "org.example:lib.core",
			"1.0+b_1", ""},
		// org/apache/maven/plugins is the artifact plugins of org.apache.maven and the group of the plugins.
		{"org/apache/maven/plugins/maven-metadata.xml", ecosystem.KindMetadata, "org.apache.maven:plugins", "",
			MediaXML},
	}
	for _, tt := range tests {
		for _, method := range []string{"GET", "HEAD"} {
			req, err := a.Parse(method, tt.path, "*/*")
			if err != nil {
				t.Fatalf("Parse(%s %q): %v", method, tt.path, err)
			}
			want := ecosystem.Request{Kind: tt.kind, Package: tt.pkg, Version: tt.version, Path: tt.path, Form: tt.form}
			if req != want {
				t.Errorf("Parse(%q) = %+v, want %+v", tt.path, req, want)
			}
		}
	}
}

func TestParseRefuses(t *testing.T) {
	a := newAdapter(t)
	long := "a/" + strings.Repeat("b", maxSegment+1) + "/maven-metadata.xml"
	for _, path := range []string{
		"", "maven-metadata.xml", "guava/maven-metadata.xml", "/guava/maven-metadata.xml",
		"com//guava/maven-metadata.xml", "com/google/guava/guava/", "com/google/guava/guava",
		"com/google.guava/guava/maven-metadata.xml", "com/google/guava/.guava/maven-metadata.xml",
		"com/google/guava/../maven-metadata.xml", "com/google/guava/guava/maven-metadata.xml.asc",
		"com/google/guava/guava/maven-metadata-central.xml", "com/google/guava/guava/archetype-catalog.xml",
		"com/google/guava/guava/1.0-SNAPSHOT/maven-metadata.xml.sha1x",
		"com/acme/internal-lib/1.0-SNAPSHOT/maven-metadata.xml", guavaDir + "1.0-SNAPSHOT/maven-metadata.xml.sha1",
		guavaDir + "1.0-snapshot/maven-metadata.xml", guavaDir + "1.0-20240101.123456-1/maven-metadata.xml",
		guavaDir + "33.4.0-jre/maven-metadata.xml", guavaDir + "1/maven-metadata.xml.md5",
		guavaDir + "33.4.0-jre/guava-33.4.0-jre", guavaDir + "33.4.0-jre/guava-33.4.0-jre.",
		guavaDir + "33.4.0-jre/guava-33.4.0-jre-.jar", guavaDir + "33.4.0-jre/guava-33.4.0-jre-sources",
		guavaDir + "33.4.0-jre/guava-33.4.0-android.jar", guavaDir + "33.4.0-jre/guava-33.4.0.jar",
		guavaDir + "33.4.0-jre/other-33.4.0-jre.jar", guavaDir + "33.4.0-jre/guava-33.4.0-jre..jar",
		guavaDir + "33.4.0-jre/guava-33.4.0-jre.jar.sha1.md5", guavaDir + "33.4.0-jre/guava-33.4.0-jre.j%61r",
		guavaDir + "1.0-SNAPSHOT/guava-1.0-SNAPSHOT.jar", guavaDir + "1.0-snapshot/guava-1.0-snapshot.pom",
		guavaDir + "1.0-SNAPSHOT/guava-1.0-20240101.123456-1.jar",
		guavaDir + "1.0-20240101.123456-1/guava-1.0-20240101.123456-1.jar",
		guavaDir + "refused/guava-refused.jar", guavaDir + "-1/guava--1.jar", guavaDir + ".1/guava-.1.jar",
		guavaDir + "1 0/guava-1 0.jar", guavaDir + "1\\0/guava-1\\0.jar",
		guavaDir + strings.Repeat("1", maxVersionLen+1) + "/guava.jar",
		"refused/guava/maven-metadata.xml", long, strings.Repeat("a/", maxPathLen/2) + "maven-metadata.xml",
	} {
		if req, err := a.Parse("GET", path, ""); err == nil {
			t.Errorf("Parse(%q) = %+v, want an error", path, req)
		} else {
			wantCode(t, err, ecosystem.CodeNotFound)
		}
	}
	for _, method := range []string{"PUT", "POST", "DELETE", "get"} {
		_, err := a.Parse(method, guavaJar, "")
		wantCode(t, err, ecosystem.CodeNotFound)
	}
}

// A message about a refused path names only values that passed their check.
func TestParseMessages(t *testing.T) {
	a := newAdapter(t)
	tests := []struct{ path, want string }{
		{guavaDir + "1.0-SNAPSHOT/guava-1.0-SNAPSHOT.jar", "mirror does not serve SNAPSHOT versions such as 1.0-SNAPSHOT"},
		{guavaDir + "33.4.0-jre/x.jar", "the file name is not guava-33.4.0-jre[-<classifier>].<extension>"},
		{"com/x\x1b/guava/maven-metadata.xml", "the path holds no valid groupId and artifactId"},
		{guavaDir + "1.0-SNAPSHOT/maven-metadata.xml",
			"mirror serves no metadata of a version directory, such as the one of a SNAPSHOT version"},
	}
	for _, tt := range tests {
		_, err := a.Parse("GET", tt.path, "")
		var ee *ecosystem.Error
		if !errors.As(err, &ee) || ee.Msg != tt.want {
			t.Errorf("Parse(%q) = %v, want the message %q", tt.path, err, tt.want)
		}
	}
}

func TestReparseRefusesAnotherRequest(t *testing.T) {
	a := newAdapter(t)
	req := parse(t, a, guavaJar)
	for _, change := range []func(*ecosystem.Request){
		func(r *ecosystem.Request) { r.Package = "com.google.guava:other" },
		func(r *ecosystem.Request) { r.Version = "33.8.0-jre" },
		func(r *ecosystem.Request) { r.Path = "x" },
	} {
		r := req
		change(&r)
		if _, err := a.reparse(r); err == nil {
			t.Errorf("reparse took %+v", r)
		}
	}
}

func TestIsSnapshot(t *testing.T) {
	for v, want := range map[string]bool{"1.0-SNAPSHOT": true, "1.0-snapshot": true, "1.0SNAPSHOT": true,
		"1.0-20240101.123456-12": true, "1.0": false, "snapshot.1": false, "1.0-20240101.12345-1": false} {
		if got := isSnapshot(v); got != want {
			t.Errorf("isSnapshot(%q) = %v, want %v", v, got, want)
		}
	}
}
