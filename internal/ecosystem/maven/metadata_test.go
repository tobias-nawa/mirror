// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package maven

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

func TestMetadataOfTheVersionList(t *testing.T) {
	a := newAdapter(t)
	for _, path := range []string{guavaDir + metadataName, guavaDir + metadataName + ".sha1"} {
		md, err := a.Metadata(context.Background(), guavaFetcher(), parse(t, a, path))
		if err != nil {
			t.Fatal(err)
		}
		want := []ecosystem.Version{
			{Package: "com.google.guava:guava", Version: "r03", Published: timeR03},
			{Package: "com.google.guava:guava", Version: "33.4.0-jre", Published: time3340},
			{Package: "com.google.guava:guava", Version: "33.8.0-android", Published: time3380},
			{Package: "com.google.guava:guava", Version: "33.8.0-jre", Published: time3380},
		}
		if string(md.Raw) != guavaMetadata || !reflect.DeepEqual(md.Versions, want) {
			t.Errorf("Metadata(%s) = %+v", path, md.Versions)
		}
	}
}

// A version mirror cannot serve is left out of the list: a snapshot, a version the rule refuses, a version with a
// character outside the layout, and a second entry of one version. A version without a POM has no time.
func TestMetadataLeavesOutVersions(t *testing.T) {
	a := newAdapter(t)
	f := newFakeFetcher()
	f.docs["g/a/"+metadataName] = `<metadata><groupId>g</groupId><artifactId>a</artifactId><versioning><versions>` +
		`<version>1.0-SNAPSHOT</version><version>refused</version><version>1 0</version><version></version>` +
		`<version>1.0</version><version>1.0</version><version>2.0</version></versions></versioning></metadata>`
	f.times["g/a/1.0/a-1.0.pom"] = time3340
	md, err := a.Metadata(context.Background(), f, parse(t, a, "g/a/"+metadataName))
	if err != nil {
		t.Fatal(err)
	}
	want := []ecosystem.Version{{Package: "g:a", Version: "1.0", Published: time3340}, {Package: "g:a", Version: "2.0"}}
	if !reflect.DeepEqual(md.Versions, want) {
		t.Errorf("Metadata = %+v, want %+v", md.Versions, want)
	}
}

func TestMetadataOfTheGroup(t *testing.T) {
	a := newAdapter(t)
	f := newFakeFetcher()
	f.docs["org/apache/maven/plugins/"+metadataName] = pluginsMetadata
	md, err := a.Metadata(context.Background(), f, parse(t, a, "org/apache/maven/plugins/"+metadataName))
	if err != nil || len(md.Versions) != 0 || string(md.Raw) != pluginsMetadata {
		t.Errorf("Metadata = %+v, %v", md, err)
	}
}

func TestMetadataErrors(t *testing.T) {
	a := newAdapter(t)
	head := `<metadata><groupId>g</groupId><artifactId>a</artifactId><versioning><versions>`
	tests := []struct {
		name, doc string
		err       error
		code      string
	}{
		{"missing", "", nil, ecosystem.CodeNotFound},
		{"no served version", head + `<version>1-SNAPSHOT</version></versions></versioning></metadata>`, nil,
			ecosystem.CodeNotFound},
		{"broken", head + `</metadata>`, nil, ecosystem.CodeUpstreamUnavailable},
		{"other artifact", strings.Replace(head, ">a<", ">b<", 1) + `</versions></versioning></metadata>`, nil,
			ecosystem.CodeUpstreamUnavailable},
		{"too large", strings.Repeat(" ", maxMetadataBytes+1), nil, ecosystem.CodeSizeLimit},
		{"too many versions", head + strings.Repeat("<version>1</version>", maxVersions+1) +
			`</versions></versioning></metadata>`, nil, ecosystem.CodeSizeLimit},
		{"too many plugins", `<metadata><plugins>` + strings.Repeat("<plugin></plugin>", maxVersions+1) +
			`</plugins></metadata>`, nil, ecosystem.CodeSizeLimit},
		{"fetch fails", "", errBroken, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeFetcher()
			if tt.doc != "" {
				f.docs["g/a/"+metadataName] = tt.doc
			}
			if tt.err != nil {
				f.errs["g/a/"+metadataName] = tt.err
			}
			_, err := a.Metadata(context.Background(), f, parse(t, a, "g/a/"+metadataName))
			if tt.code == "" {
				if !errors.Is(err, tt.err) {
					t.Fatalf("error = %v, want %v", err, tt.err)
				}
				return
			}
			wantCode(t, err, tt.code)
		})
	}
}

// A failed request for the time of one POM fails the list; a missing POM does not.
func TestMetadataTimeErrors(t *testing.T) {
	a := newAdapter(t)
	f := guavaFetcher()
	f.errs[guavaDir+"r03/guava-r03.pom"] = errBroken
	if _, err := a.Metadata(context.Background(), f, parse(t, a, guavaDir+metadataName)); !errors.Is(err, errBroken) {
		t.Errorf("error = %v, want %v", err, errBroken)
	}
	req := parse(t, a, guavaDir+metadataName)
	if _, err := a.Metadata(context.Background(), f, ecosystem.Request{Kind: req.Kind, Path: req.Path}); err == nil {
		t.Error("Metadata took a request that does not match its path")
	}
}

func TestMetadataOfAFile(t *testing.T) {
	a := newAdapter(t)
	tests := []struct {
		path    string
		raw     string
		version string
		hash    ecosystem.Hash
		pub     time.Time
	}{
		{guavaJar, "", "33.4.0-jre", ecosystem.Hash{Algorithm: HashSHA1, Value: guavaJarSHA}, time3340},
		{guavaJar + ".sha1", guavaJarSHA, "33.4.0-jre", ecosystem.Hash{Algorithm: HashSHA1, Value: guavaJarSHA},
			time3340},
		{guavaJar + ".md5", "550e5cda432fb325dda846211067c31c", "33.4.0-jre",
			ecosystem.Hash{Algorithm: HashSHA1, Value: guavaJarSHA}, time3340},
		{jar880, "", "33.8.0-jre", ecosystem.Hash{Algorithm: HashSHA512, Value: jar880S512}, time3380},
		{jar880 + ".sha1", jar880SHA1, "33.8.0-jre", ecosystem.Hash{Algorithm: HashSHA512, Value: jar880S512},
			time3380},
	}
	for _, tt := range tests {
		f := guavaFetcher()
		md, err := a.Metadata(context.Background(), f, parse(t, a, tt.path))
		if err != nil {
			t.Fatalf("Metadata(%s): %v", tt.path, err)
		}
		file := strings.TrimSuffix(strings.TrimSuffix(tt.path, ".sha1"), ".md5")
		want := ecosystem.Version{Package: "com.google.guava:guava", Version: tt.version, Published: tt.pub,
			Files: []ecosystem.File{{Path: file, Source: file, Hashes: []ecosystem.Hash{tt.hash}, Published: tt.pub}}}
		if string(md.Raw) != tt.raw || len(md.Versions) != 1 || !reflect.DeepEqual(md.Versions[0], want) {
			t.Errorf("Metadata(%s) = %q %+v, want %q %+v", tt.path, md.Raw, md.Versions, tt.raw, want)
		}
	}
}

// Without a time of its own a file gets no time for its version either, and without ModTime no time at all.
func TestMetadataOfAFileWithoutTimes(t *testing.T) {
	a := newAdapter(t)
	f := guavaFetcher()
	delete(f.times, guavaJar)
	md, err := a.Metadata(context.Background(), f, parse(t, a, guavaJar))
	if err != nil || !md.Versions[0].Published.IsZero() || !md.Versions[0].Files[0].Published.IsZero() {
		t.Errorf("Metadata without the time of the file = %+v, %v", md, err)
	}
	md, err = a.Metadata(context.Background(), getOnly{guavaFetcher()}, parse(t, a, guavaJar))
	if err != nil || !md.Versions[0].Published.IsZero() || len(md.Versions[0].Files[0].Hashes) != 1 {
		t.Errorf("Metadata without ModTime = %+v, %v", md, err)
	}
	md, err = a.Metadata(context.Background(), getOnly{guavaFetcher()}, parse(t, a, guavaDir+metadataName))
	if err != nil || len(md.Versions) != 4 || !md.Versions[3].Published.IsZero() {
		t.Errorf("Metadata of the list without ModTime = %+v, %v", md, err)
	}
}

func TestMetadataOfAFileErrors(t *testing.T) {
	a := newAdapter(t)
	tests := []struct {
		name   string
		path   string
		change func(*fakeFetcher)
		code   string
		err    error
	}{
		{"no file", guavaDir + "33.4.0-jre/guava-33.4.0-jre-tests.jar", nil, ecosystem.CodeNotFound, nil},
		{"no checksum file", guavaJar + ".sha256", nil, ecosystem.CodeNotFound, nil},
		{"broken checksum file", guavaJar + ".md5", func(f *fakeFetcher) { f.docs[guavaJar+".md5"] = "x" },
			ecosystem.CodeUpstreamUnavailable, nil},
		{"time fails", guavaJar, func(f *fakeFetcher) { f.errs[guavaJar] = errBroken }, "", errBroken},
		{"time of the POM fails", guavaJar, func(f *fakeFetcher) {
			f.errs[guavaDir+"33.4.0-jre/guava-33.4.0-jre.pom"] = errBroken
		}, "", errBroken},
		{"checksum fails", guavaJar, func(f *fakeFetcher) { f.errs[guavaJar+".sha512"] = errBroken }, "", errBroken},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := guavaFetcher()
			if tt.change != nil {
				tt.change(f)
			}
			_, err := a.Metadata(context.Background(), f, parse(t, a, tt.path))
			if tt.err != nil {
				if !errors.Is(err, tt.err) {
					t.Fatalf("error = %v, want %v", err, tt.err)
				}
				return
			}
			wantCode(t, err, tt.code)
		})
	}
}

// A POM missing for one version gives that version no time, and a file request still finds the file.
func TestMetadataOfAFileWithoutPOM(t *testing.T) {
	a := newAdapter(t)
	f := guavaFetcher()
	delete(f.times, guavaDir+"33.4.0-jre/guava-33.4.0-jre.pom")
	md, err := a.Metadata(context.Background(), f, parse(t, a, guavaJar))
	if err != nil || !md.Versions[0].Published.IsZero() || !md.Versions[0].Files[0].Published.Equal(time3340) {
		t.Errorf("Metadata = %+v, %v", md, err)
	}
}
