// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package maven

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// render runs Metadata and Render for path on the guava fake.
func render(t *testing.T, a *Adapter, path string, hidden map[string]bool) (string, error) {
	t.Helper()
	req := parse(t, a, path)
	md, err := a.Metadata(context.Background(), guavaFetcher(), req)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	err = a.Render(&b, req, md, hidden, mirrorBase)
	if err != nil && b.Len() != 0 {
		t.Fatalf("Render wrote %d bytes and returned %v", b.Len(), err)
	}
	return b.String(), err
}

const guavaHidden = `<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>com.google.guava</groupId>
  <artifactId>guava</artifactId>
  <versioning>
    <latest>33.8.0-android</latest>
    <release>33.8.0-android</release>
    <versions>
      <version>r03</version>
      <version>33.4.0-jre</version>
      <version>33.8.0-android</version>
    </versions>
    <lastUpdated>20261102180748</lastUpdated>
  </versioning>
</metadata>
`

func TestRenderMetadata(t *testing.T) {
	a := newAdapter(t)
	got, err := render(t, a, guavaDir+metadataName, map[string]bool{"33.8.0-jre": true})
	if err != nil || got != guavaHidden {
		t.Errorf("Render = %v\n%s\nwant\n%s", err, got, guavaHidden)
	}
	got, err = render(t, a, guavaDir+metadataName, nil)
	if err != nil || !strings.Contains(got, "<latest>33.8.0-jre</latest>") ||
		!strings.Contains(got, "<version>33.8.0-jre</version>") {
		t.Errorf("Render with nothing hidden = %v\n%s", err, got)
	}
	got, err = render(t, a, guavaDir+metadataName, map[string]bool{"33.8.0-jre": true, "33.8.0-android": true})
	if err != nil || !strings.Contains(got, "<release>33.4.0-jre</release>") || strings.Contains(got, "33.8.0") {
		t.Errorf("Render with both 33.8.0 hidden = %v\n%s", err, got)
	}
	all := map[string]bool{"r03": true, "33.4.0-jre": true, "33.8.0-android": true, "33.8.0-jre": true}
	if got, err := render(t, a, guavaDir+metadataName, all); !errors.Is(err, ecosystem.ErrHidden) {
		t.Errorf("Render with every version hidden = %q, %v, want %v", got, err, ecosystem.ErrHidden)
	}
}

// The digest of a checksum file of the metadata is the digest of the bytes Render writes for the metadata.
func TestRenderMetadataSums(t *testing.T) {
	a := newAdapter(t)
	hidden := map[string]bool{"33.8.0-jre": true}
	for _, alg := range sumAlgorithms {
		got, err := render(t, a, guavaDir+metadataName+"."+alg, hidden)
		if want := digest(alg, []byte(guavaHidden)); err != nil || got != want {
			t.Errorf("Render of the .%s file = %q, %v, want %q", alg, got, err, want)
		}
	}
	all := map[string]bool{"r03": true, "33.4.0-jre": true, "33.8.0-android": true, "33.8.0-jre": true}
	if _, err := render(t, a, guavaDir+metadataName+".sha1", all); !errors.Is(err, ecosystem.ErrHidden) {
		t.Errorf("Render of the .sha1 file with every version hidden: %v", err)
	}
}

// latest and release that name no served version move to the newest served one, and a lastUpdated that is not 14
// digits is left out. Values pass through the XML escaping.
func TestRenderMetadataPointers(t *testing.T) {
	a := newAdapter(t)
	f := newFakeFetcher()
	f.docs["g/a/"+metadataName] = `<metadata><groupId>g</groupId><artifactId>a</artifactId><versioning>` +
		`<latest>9.0</latest><versions><version>1.10</version><version>1.9</version><version>1.2</version>` +
		`</versions><lastUpdated>2026</lastUpdated></versioning></metadata>`
	req := parse(t, a, "g/a/"+metadataName)
	md, err := a.Metadata(context.Background(), f, req)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := a.Render(&b, req, md, map[string]bool{"1.9": true}, mirrorBase); err != nil {
		t.Fatal(err)
	}
	got := b.String()
	if !strings.Contains(got, "<latest>1.10</latest>") || !strings.Contains(got, "<release>1.10</release>") ||
		strings.Contains(got, "lastUpdated") || strings.Contains(got, "1.9") {
		t.Errorf("Render =\n%s", got)
	}
	var e bytes.Buffer
	element(&e, "", "x", `<&"`)
	if e.String() != "<x>&lt;&amp;&#34;</x>\n" {
		t.Errorf("element = %q", e.String())
	}
}

// lastUpdated is passed on only as the 14 digits of yyyyMMddHHmmss: anything else is upstream text that a client
// would parse as a time.
func TestValidLastUpdated(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"20261102180748", true},
		{"00000000000000", true},
		{"", false},
		{"2026110218074", false},
		{"202611021807480", false},
		{"2026-11-02T1807", false},
		{"2026110218074x", false},
		{"20261102 80748", false},
	}
	for _, tt := range tests {
		if got := validLastUpdated(tt.in); got != tt.want {
			t.Errorf("validLastUpdated(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

// Only versions that Metadata reported for the package are listed.
func TestRenderMetadataListsReportedVersions(t *testing.T) {
	a := newAdapter(t)
	req := parse(t, a, guavaDir+metadataName)
	md := ecosystem.Metadata{Raw: []byte(guavaMetadata), Versions: []ecosystem.Version{
		{Package: "com.google.guava:guava", Version: "r03"}, {Package: "other:x", Version: "33.4.0-jre"},
	}}
	var b bytes.Buffer
	if err := a.Render(&b, req, md, nil, mirrorBase); err != nil || strings.Count(b.String(), "<version>") != 1 {
		t.Errorf("Render = %v\n%s", err, b.String())
	}
}

func TestRenderGroupMetadata(t *testing.T) {
	a := newAdapter(t)
	f := newFakeFetcher()
	path := "org/apache/maven/plugins/" + metadataName
	f.docs[path] = strings.Replace(pluginsMetadata, "</plugins>", `<plugin><prefix>acr</prefix>`+
		`<artifactId>other</artifactId></plugin><plugin><prefix>bad prefix</prefix><artifactId>x</artifactId>`+
		`</plugin><plugin><prefix>x</prefix><artifactId>.x</artifactId></plugin></plugins>`, 1)
	req := parse(t, a, path)
	md, err := a.Metadata(context.Background(), f, req)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	want := `<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <plugins>
    <plugin>
      <prefix>acr</prefix>
      <artifactId>maven-acr-plugin</artifactId>
    </plugin>
    <plugin>
      <prefix>dependency</prefix>
      <artifactId>maven-dependency-plugin</artifactId>
    </plugin>
  </plugins>
</metadata>
`
	if err := a.Render(&b, req, md, nil, mirrorBase); err != nil || b.String() != want {
		t.Errorf("Render = %v\n%s", err, b.String())
	}
}

func TestRenderFileSum(t *testing.T) {
	a := newAdapter(t)
	tests := []struct {
		path   string
		hidden map[string]bool
		want   string
		err    error
	}{
		{guavaJar + ".sha1", nil, guavaJarSHA, nil},
		{guavaJar + ".md5", nil, "550e5cda432fb325dda846211067c31c", nil},
		{jar880 + ".sha512", nil, jar880S512, nil},
		{jar880 + ".sha1", map[string]bool{"33.4.0-jre": true}, jar880SHA1, nil},
		{jar880 + ".sha1", map[string]bool{"33.8.0-jre": true}, "", ecosystem.ErrHidden},
		{jar880 + ".sha512", map[string]bool{jar880: true}, "", ecosystem.ErrHidden},
	}
	for _, tt := range tests {
		got, err := render(t, a, tt.path, tt.hidden)
		if got != tt.want || !errors.Is(err, tt.err) {
			t.Errorf("Render(%s) = %q, %v, want %q, %v", tt.path, got, err, tt.want, tt.err)
		}
	}
}

func TestRenderErrors(t *testing.T) {
	a := newAdapter(t)
	sumReq := parse(t, a, guavaJar+".sha1")
	good, err := a.Metadata(context.Background(), guavaFetcher(), sumReq)
	if err != nil {
		t.Fatal(err)
	}
	noHash := good
	noHash.Versions = []ecosystem.Version{good.Versions[0]}
	noHash.Versions[0].Files = []ecosystem.File{{Path: guavaJar, Source: guavaJar}}
	otherFile := good
	otherFile.Versions = []ecosystem.Version{good.Versions[0]}
	otherFile.Versions[0].Files = []ecosystem.File{{Path: jar880, Hashes: good.Versions[0].Files[0].Hashes}}
	brokenRaw := good
	brokenRaw.Raw = []byte("x")
	tests := []struct {
		name   string
		req    ecosystem.Request
		md     ecosystem.Metadata
		hidden bool // the error is ErrHidden
	}{
		{"a file", parse(t, a, guavaJar), good, false},
		{"another path", ecosystem.Request{Kind: sumReq.Kind, Package: sumReq.Package, Path: "x"}, good, false},
		{"no version", sumReq, ecosystem.Metadata{Raw: good.Raw}, false},
		{"no hash", sumReq, noHash, true},
		{"other file", sumReq, otherFile, false},
		{"broken raw", sumReq, brokenRaw, false},
		{"broken metadata", parse(t, a, guavaDir+metadataName), ecosystem.Metadata{Raw: []byte("<x/>")}, false},
	}
	for _, tt := range tests {
		var b bytes.Buffer
		err := a.Render(&b, tt.req, tt.md, nil, mirrorBase)
		if err == nil || b.Len() != 0 || errors.Is(err, ecosystem.ErrHidden) != tt.hidden {
			t.Errorf("%s: Render wrote %q and returned %v", tt.name, b.String(), err)
		}
	}
	if err := a.Render(failWriter{}, sumReq, good, nil, mirrorBase); err == nil {
		t.Error("Render did not return the error of the writer")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errBroken }
