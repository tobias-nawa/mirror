// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/archive"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/gomod"
)

// sumRecord answers a checksum database lookup with one record, as the core does after it verified the record.
type sumRecord string

func (s sumRecord) Lookup(context.Context, string, string) ([]byte, error) { return []byte(s), nil }

// infoFetcher answers every .info request with one document.
type infoFetcher string

func (f infoFetcher) Get(_ context.Context, source, _ string) (io.ReadCloser, error) {
	if !strings.HasSuffix(source, ".info") {
		return nil, ecosystem.ErrNotFound
	}
	return io.NopCloser(strings.NewReader(string(f))), nil
}

// goFile is a module version under internal/archive/testdata/gomod with its record in the checksum database.
type goFile struct {
	file, module, version, record string
}

// TestGomodHashesMatchArchive runs the hash check of step 9 in "One package request" of
// docs/concepts/06-architecture.md for Go modules: the adapter states the h1 hashes of the checksum database
// record, and what internal/archive computes from the bytes must equal them. The core passes the module and the
// version of the request to GoZipHash, so the zip of another version fails.
func TestGomodHashesMatchArchive(t *testing.T) {
	t.Parallel()
	files := []goFile{
		{"quote-v1.5.2", "rsc.io/quote", "v1.5.2",
			"rsc.io/quote v1.5.2 h1:w5fcysjrx7yqtD/aO+QwRjYZOKnaM9Uh2b40tElTs3Y=\n" +
				"rsc.io/quote v1.5.2/go.mod h1:LzX7hefJvL54yjefDEDHNONDjII0t9xZLPXsUe+TKr0=\n"},
		{"sampler-v1.3.0", "rsc.io/sampler", "v1.3.0",
			"rsc.io/sampler v1.3.0 h1:7uVkIFmeBqHfdjD+gZwtXXI+RODJ2Wc4O7MPEh/QiW4=\n" +
				"rsc.io/sampler v1.3.0/go.mod h1:T1hPZKmBbMNahiBKFy5HrXp6adAjACjK9JXDnKaTXpA=\n"},
	}
	for _, f := range files {
		t.Run(f.module, func(t *testing.T) {
			a := gomod.New(gomod.Options{Sums: sumRecord(f.record)})
			req, err := a.Parse("GET", f.module+"/@v/"+f.version+".zip", "")
			if err != nil {
				t.Fatal(err)
			}
			md, err := a.Metadata(context.Background(), infoFetcher(`{"Version":"`+f.version+`"}`), req)
			if err != nil {
				t.Fatal(err)
			}
			for _, file := range md.Versions[0].Files {
				if len(file.Hashes) != 1 {
					t.Fatalf("file %s has hashes %v, want one", file.Path, file.Hashes)
				}
				got := computeGoHash(t, file, f)
				if want := file.Hashes[0].Value; got != want {
					t.Errorf("file %s: archive computed %q, the adapter states %q", file.Path, got, want)
				}
			}
			data := moduleZip(t, f.file)
			if _, err := archive.GoZipHash(context.Background(), bytes.NewReader(data), int64(len(data)), f.module,
				"v9.9.9", archive.DefaultLimits()); err == nil {
				t.Error("the zip passed as another version")
			}
		})
	}
}

// computeGoHash computes the hash of file with the algorithm the adapter names, as the core does.
func computeGoHash(t *testing.T, file ecosystem.File, f goFile) string {
	t.Helper()
	switch alg := file.Hashes[0].Algorithm; alg {
	case gomod.HashMod:
		return archive.GoModHash(sha256.Sum256(readTestdata(t, f.file+".mod")))
	case gomod.HashZip:
		data := moduleZip(t, f.file)
		h, err := archive.GoZipHash(context.Background(), bytes.NewReader(data), int64(len(data)), f.module, f.version,
			archive.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		return h
	default:
		t.Fatalf("unknown algorithm %q", alg)
		return ""
	}
}

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("archive", "testdata", "gomod", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// moduleZip builds the zip of a module from the text form under internal/archive/testdata/gomod: a line
// "-- <path> --" starts a file, as in the txtar format of golang.org/x/tools/txtar. The repository tracks no
// archive (gate binary). The zip hash covers only names and contents, so the rebuilt zip has the hash of the zip
// from proxy.golang.org.
func moduleZip(t *testing.T, name string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	var file io.Writer
	for _, line := range bytes.SplitAfter(readTestdata(t, name+".txtar"), []byte("\n")) {
		var err error
		if text := string(line); strings.HasPrefix(text, "-- ") && strings.HasSuffix(text, " --\n") {
			file, err = w.Create(strings.TrimSuffix(strings.TrimPrefix(text, "-- "), " --\n"))
		} else if file != nil {
			_, err = file.Write(line)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil || file == nil {
		t.Fatalf("%s.txtar: %v, or no file in it", name, err)
	}
	return buf.Bytes()
}
