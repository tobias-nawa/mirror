// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package maven

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// pluginsMetadata is the start of the group metadata of org.apache.maven.plugins as Maven Central sent it on
// 2026-12-18.
const pluginsMetadata = `<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <plugins>
    <plugin>
      <name>Apache Maven ACR Plugin</name>
      <prefix>acr</prefix>
      <artifactId>maven-acr-plugin</artifactId>
    </plugin>
    <plugin>
      <name>Apache Maven Dependency Plugin</name>
      <prefix>dependency</prefix>
      <artifactId>maven-dependency-plugin</artifactId>
    </plugin>
  </plugins>
</metadata>
`

func TestParseMetadata(t *testing.T) {
	doc, err := parseMetadata([]byte(guavaMetadata), "com.google.guava", "guava")
	want := document{groupID: "com.google.guava", artifactID: "guava", latest: "33.8.0-jre", release: "33.8.0-jre",
		lastUpdated: "20261102180748", versions: []string{"r03", "33.4.0-jre", "33.8.0-android", "33.8.0-jre"},
		hasVersioning: true}
	if err != nil || !reflect.DeepEqual(doc, want) {
		t.Fatalf("parseMetadata = %+v, %v, want %+v", doc, err, want)
	}
	doc, err = parseMetadata([]byte(pluginsMetadata), "org.apache.maven", "plugins")
	plugins := []plugin{{"acr", "maven-acr-plugin"}, {"dependency", "maven-dependency-plugin"}}
	if err != nil || doc.hasVersioning || !reflect.DeepEqual(doc.plugins, plugins) {
		t.Fatalf("parseMetadata of the plugins = %+v, %v", doc, err)
	}
}

// TestParseMetadataForms reads forms the format allows: the namespace of the model, comments, entities and
// character references, CDATA, white space around values, and elements mirror does not read.
func TestParseMetadataForms(t *testing.T) {
	tests := []struct{ name, doc string }{
		{"namespace", `<metadata xmlns="` + metadataNamespace + `" modelVersion="1.1.0"><groupId>g</groupId>` +
			`<artifactId>a</artifactId><versioning><versions><version>1.0</version></versions></versioning></metadata>`},
		{"comments and references", `<!-- c --><metadata><groupId>&#103;</groupId><artifactId>a</artifactId>` +
			`<versioning><!-- x --><versions><version> 1&#46;0 </version></versions></versioning></metadata><!-- e -->`},
		{"cdata", `<metadata><groupId><![CDATA[g]]></groupId><artifactId>a</artifactId><versioning><versions>` +
			`<version>1.0</version></versions></versioning></metadata>`},
		{"skipped elements", `<metadata><groupId>g</groupId><artifactId>a</artifactId><version>9</version>` +
			`<versioning><snapshot><timestamp>1</timestamp></snapshot><versions><version>1.0</version></versions>` +
			`<x:version xmlns:x="urn:other">2.0</x:version></versioning><plugins/></metadata>`},
	}
	for _, tt := range tests {
		doc, err := parseMetadata([]byte(tt.doc), "g", "a")
		if err != nil || doc.groupID != "g" || len(doc.versions) != 1 || doc.versions[0] != "1.0" {
			t.Errorf("%s: parseMetadata = %+v, %v", tt.name, doc, err)
		}
	}
}

func TestParseMetadataRefuses(t *testing.T) {
	head := `<metadata><groupId>g</groupId><artifactId>a</artifactId>`
	tail := `<versioning><versions><version>1.0</version></versions></versioning></metadata>`
	deep := head + strings.Repeat("<x>", maxDepth+1) + strings.Repeat("</x>", maxDepth+1) + tail
	many := head + "<versioning><versions>" + strings.Repeat("<version>1</version>", maxVersions+1) +
		"</versions></versioning></metadata>"
	tests := []struct {
		name, doc string
		want      error
	}{
		{"doctype", `<!DOCTYPE metadata [<!ENTITY a "x">]>` + head + tail, errDirective},
		{"entity expansion", `<!DOCTYPE m [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]>` + head +
			`<versioning><versions><version>&b;</version></versions></versioning></metadata>`, errDirective},
		{"directive in the root", head + `<!DOCTYPE x>` + tail, errDirective},
		{"processing instruction", `<?xml-stylesheet href="x"?>` + head + tail, errProcInst},
		{"processing instruction in the root", head + `<?php x?>` + tail, errProcInst},
		{"other root", `<project>` + `</project>`, errRoot},
		{"root in another namespace", `<metadata xmlns="urn:x"></metadata>`, errRoot},
		{"text before the root", `x` + head + tail, errRoot},
		{"second versioning", head + `<versioning/>` + tail, errDuplicate},
		{"second release", head + `<versioning><release>1</release><release>2</release></versioning></metadata>`,
			errDuplicate},
		{"second versions", head + `<versioning><versions/><versions/></versioning></metadata>`, errDuplicate},
		{"second groupId", `<metadata><groupId>g</groupId>` + head[10:] + tail, errDuplicate},
		{"second prefix", `<metadata><plugins><plugin><prefix>a</prefix><prefix>b</prefix></plugin></plugins></metadata>`,
			errDuplicate},
		{"mixed content", head + `<versioning><versions><version>1<b/></version></versions></versioning></metadata>`,
			errMixed},
		{"too deep", deep, errTooDeep},
		{"too many versions", many, errTooMany},
		{"long text", head + `<versioning><latest>` + strings.Repeat("1", maxTextLen+1) + `</latest></versioning>` +
			`</metadata>`, errTextTooLong},
		{"data after the root", head + tail + `<metadata/>`, errAfterRoot},
		{"text after the root", head + tail + `x`, errAfterRoot},
		{"no versioning", `<metadata><groupId>g</groupId><artifactId>a</artifactId></metadata>`, errNoVersions},
		{"empty", ``, errNoVersions},
		{"other groupId", strings.Replace(head, ">g<", ">h<", 1) + tail, errOtherName},
		{"no artifactId", `<metadata><groupId>g</groupId>` + tail, errOtherName},
	}
	for _, tt := range tests {
		if doc, err := parseMetadata([]byte(tt.doc), "g", "a"); !errors.Is(err, tt.want) {
			t.Errorf("%s: parseMetadata = %+v, %v, want %v", tt.name, doc, err, tt.want)
		}
	}
	for _, doc := range []string{
		`<?xml version="1.0" encoding="ISO-8859-1"?>` + head + tail,
		head + `<versioning><versions><version>&ext;</version></versions></versioning></metadata>`,
		head + tail[:30], head + `</versioning>` + tail, "<metadata>\xff</metadata>",
	} {
		if _, err := parseMetadata([]byte(doc), "g", "a"); err == nil {
			t.Errorf("parseMetadata took %q", doc)
		}
	}
}

func TestParseMetadataTokenLimit(t *testing.T) {
	doc := `<metadata>` + strings.Repeat("<!---->", maxTokens) + `</metadata>`
	if _, err := parseMetadata([]byte(doc), "g", "a"); !errors.Is(err, errTooMany) {
		t.Errorf("parseMetadata of %d comments: %v, want %v", maxTokens, err, errTooMany)
	}
}
