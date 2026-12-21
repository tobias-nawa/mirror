// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package archive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// goModule is a real module version with the go.sum lines that sum.golang.org holds for it. The zip and the .mod
// were fetched from proxy.golang.org with "go mod download -json", which checked both against the checksum database.
// The repository tracks no archive (gate binary), so testdata/gomod holds the files of each zip as text, and the
// test builds the zip again. The zip hash covers only names and contents, so the rebuilt zip has the hash of the
// original. All three modules are under the BSD-3-Clause license of The Go Authors; each holds its LICENSE file.
type goModule struct {
	file, module, version, zipSum, modSum string
}

func goModules() []goModule {
	return []goModule{
		{"quote-v1.5.2", "rsc.io/quote", "v1.5.2",
			"w5fcysjrx7yqtD/aO+QwRjYZOKnaM9Uh2b40tElTs3Y=", "LzX7hefJvL54yjefDEDHNONDjII0t9xZLPXsUe+TKr0="},
		{"sampler-v1.3.0", "rsc.io/sampler", "v1.3.0",
			"7uVkIFmeBqHfdjD+gZwtXXI+RODJ2Wc4O7MPEh/QiW4=", "T1hPZKmBbMNahiBKFy5HrXp6adAjACjK9JXDnKaTXpA="},
		{"xerrors-v0.0.0-20240903120638-7835f813f4da", "golang.org/x/xerrors", "v0.0.0-20240903120638-7835f813f4da",
			"noIWHXmPHxILtqtCOPIhSt0ABwskkZKjD3bXGnZGpNY=", "NDW/Ps6MPRej6fsCIbMTohpP40sJ/P/vI1MoTEGwX90="},
	}
}

func readGoTestdata(tb testing.TB, name string) []byte {
	tb.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "gomod", name))
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

// goModuleZip builds the zip of a module from its files in testdata/gomod/<name>.txtar. The format is the one of
// golang.org/x/tools/txtar: a line "-- <path> --" starts a file, and the text before the first such line is a
// comment. A file that the format would change shows up as a wrong hash in TestGoHashOfRealModules.
func goModuleZip(tb testing.TB, name string) []byte {
	tb.Helper()
	var entries []zipEntry
	for _, line := range bytes.SplitAfter(readGoTestdata(tb, name+".txtar"), []byte("\n")) {
		text := string(line)
		if strings.HasPrefix(text, "-- ") && strings.HasSuffix(text, " --\n") {
			entries = append(entries, zfile(strings.TrimSuffix(strings.TrimPrefix(text, "-- "), " --\n"), ""))
			continue
		}
		if len(entries) > 0 {
			last := &entries[len(entries)-1]
			last.body = append(last.body, line...)
		}
	}
	if len(entries) == 0 {
		tb.Fatalf("%s.txtar holds no file", name)
	}
	return buildZip(tb, entries...)
}

func goZipHash(data []byte, module, version string, lim Limits) (string, error) {
	return GoZipHash(context.Background(), bytes.NewReader(data), int64(len(data)), module, version, lim)
}

func TestGoHashOfRealModules(t *testing.T) {
	for _, m := range goModules() {
		t.Run(m.module, func(t *testing.T) {
			got, err := goZipHash(goModuleZip(t, m.file), m.module, m.version, DefaultLimits())
			if err != nil || got != m.zipSum {
				t.Errorf("GoZipHash = %q, %v; want %q", got, err, m.zipSum)
			}
			if got := GoModHash(sha256.Sum256(readGoTestdata(t, m.file+".mod"))); got != m.modSum {
				t.Errorf("GoModHash = %q, want %q", got, m.modSum)
			}
		})
	}
}

func TestGoZipHashOtherVersion(t *testing.T) {
	m := goModules()[0]
	_, err := goZipHash(goModuleZip(t, m.file), m.module, "v1.5.1", DefaultLimits())
	if kind(err) != "rule:"+RuleGoPrefix {
		t.Errorf("got %v, want rule %s", err, RuleGoPrefix)
	}
}

// goHashLimits allow a declared go.mod of more than 16 MiB, so that the rule of the go command is reached.
func goHashLimits() Limits {
	l := testLimits()
	l.MaxEntrySize, l.MaxTotalSize = 64<<20, 64<<20
	return l
}

// declared is an entry whose header declares size bytes and holds one byte.
func declared(tb testing.TB, name string, size uint64) zipEntry {
	data := []byte("x")
	return rawDeflate(tb, name, data, size, crc32.ChecksumIEEE(data))
}

func TestGoZipHash(t *testing.T) {
	const p = "example.com/m@v1.0.0/"
	tests := []struct {
		name string
		data func(tb testing.TB) []byte
		lim  func(l *Limits)
		// want is the hash, cross-checked against dirhash.HashZip of golang.org/x/mod v0.42.0, or an error kind.
		want string
	}{
		{name: "files", data: zipOf(zfile(p+"go.mod", "module example.com/m\n"), zfile(p+"a.go", "package m\n")),
			want: "SXy42eQ/QbleX7vtuAPFnaM3tNuQnfeo7rulG/p7iOw="},
		{name: "order of the zip", data: zipOf(zfile(p+"a.go", "package m\n"), zfile(p+"go.mod", "module example.com/m\n")),
			want: "SXy42eQ/QbleX7vtuAPFnaM3tNuQnfeo7rulG/p7iOw="},
		{name: "directories count as empty files", data: zipOf(zdir(p), zdir(p+"sub/"), zfile(p+"sub/b.go", "package sub\n")),
			want: "0agRd+R7z5Wg+3yFyB1MW3Fo0vU/uGnQyGw6qW/y0lM="},
		{name: "empty zip", data: zipOf(), want: "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="},
		{name: "duplicate name", data: zipOf(zfile(p+"a.go", "1"), zfile(p+"a.go", "2")), want: "rule:" + RuleDuplicate},
		{name: "names equal under case folding", data: zipOf(zfile(p+"a.go", "1"), zfile(p+"A.go", "2")),
			want: "rule:" + RuleDuplicate},
		{name: "name with a newline", data: zipOf(zfile(p+"a\nb.go", "1")), want: "rule:" + RuleNameControl},
		{name: "file outside the prefix", data: zipOf(zfile(p+"a.go", "1"), zfile("example.com/n@v1.0.0/a.go", "2")),
			want: "rule:" + RuleGoPrefix},
		{name: "prefix as a file", data: zipOf(zfile("example.com/m@v1.0.0", "1")), want: "rule:" + RuleGoPrefix},
		{name: "semicolon", data: zipOf(zfile(p+"a;b.go", "1")), want: "rule:" + RuleGoFileName},
		{name: "quote", data: zipOf(zfile(p+"a'b.go", "1")), want: "rule:" + RuleGoFileName},
		{name: "backquote", data: zipOf(zfile(p+"a`b.go", "1")), want: "rule:" + RuleGoFileName},
		{name: "copyright sign", data: zipOf(zfile(p+"a\u00a9.go", "1")), want: "rule:" + RuleGoFileName},
		{name: "no-break space", data: zipOf(zfile(p+"a\u00a0b.go", "1")), want: "rule:" + RuleGoFileName},
		{name: "emoji", data: zipOf(zfile(p+"a\U0001f600.go", "1")), want: "rule:" + RuleGoFileName},
		{name: "folder with a semicolon", data: zipOf(zdir(p + "a;b/")), want: "rule:" + RuleGoFileName},
		{name: "longer version", data: zipOf(zfile("example.com/m@v1.0.01/a.go", "1")), want: "rule:" + RuleGoPrefix},
		{name: "too many files", data: zipOf(zfile(p+"1", ""), zfile(p+"2", ""), zfile(p+"3", ""), zfile(p+"4", ""),
			zfile(p+"5", ""), zfile(p+"6", ""), zfile(p+"7", ""), zfile(p+"8", ""), zfile(p+"9", "")),
			want: "limit:" + LimitEntries},
		{name: "go.mod in a folder", data: zipOf(zfile(p+"sub/go.mod", "module x\n")), want: "rule:" + RuleGoMod},
		{name: "go.mod in upper case", data: zipOf(zfile(p+"GO.MOD", "module x\n")), want: "rule:" + RuleGoMod},
		{name: "folder named go.mod", data: zipOf(zdir(p + "sub/go.mod/")),
			want: "+av4hkmYDjHjWEnlpGrOpB2Cwhtjfr4ZzBmCylSntTQ="},
		{name: "large go.mod", data: rawZip(func(tb testing.TB) zipEntry { return declared(tb, p+"go.mod", 16<<20+1) }),
			lim: func(l *Limits) { *l = goHashLimits() }, want: "limit:" + LimitEntrySize},
		{name: "large LICENSE", data: rawZip(func(tb testing.TB) zipEntry { return declared(tb, p+"LICENSE", 16<<20+1) }),
			lim: func(l *Limits) { *l = goHashLimits() }, want: "limit:" + LimitEntrySize},
		{name: "large file elsewhere", data: rawZip(func(tb testing.TB) zipEntry {
			return declared(tb, p+"sub/LICENSE", 16<<20+1)
		}), lim: func(l *Limits) { *l = goHashLimits() }, want: "rule:" + RuleFormat},
		{name: "not a zip", data: func(testing.TB) []byte { return []byte("not a zip") }, want: "rule:" + RuleFormat},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lim := testLimits()
			if tt.lim != nil {
				tt.lim(&lim)
			}
			got, err := goZipHash(tt.data(t), "example.com/m", "v1.0.0", lim)
			if err != nil {
				got = kind(err)
			}
			if got != tt.want {
				t.Errorf("got %s (%v), want %s", got, err, tt.want)
			}
		})
	}
}

// TestGoZipHashAllowsGoFileNames passes every character that fileNameOK in golang.org/x/mod/module allows.
func TestGoZipHashAllowsGoFileNames(t *testing.T) {
	const p = "example.com/m@v1.0.0/"
	data := buildZip(t, zfile(p+"Az09 !#$%&()+,-.=@[]^_{}~.go", "1"), zfile(p+"\u00e9t\u00e9/\u4e2d.go", "2"))
	if _, err := goZipHash(data, "example.com/m", "v1.0.0", testLimits()); err != nil {
		t.Errorf("got %v, want no error", err)
	}
}

func TestGoZipHashCapsTheLimits(t *testing.T) {
	lim := DefaultLimits()
	lim.MaxInputSize = 1 << 40
	_, err := GoZipHash(context.Background(), bytes.NewReader(nil), goMaxZip+1, "example.com/m", "v1.0.0", lim)
	if kind(err) != "limit:"+LimitInputSize {
		t.Fatalf("got %v, want limit %s", err, LimitInputSize)
	}
	if le := err.(*LimitError); le.Max != goMaxZip {
		t.Errorf("limit %d, want %d", le.Max, goMaxZip)
	}
}

func TestGoZipHashRefusesBadInput(t *testing.T) {
	data := buildZip(t, zfile("example.com/m@v1.0.0/a.go", "1"))
	tests := []struct {
		name, module, version string
		lim                   func(l *Limits)
	}{
		{name: "empty module", module: "", version: "v1.0.0"},
		{name: "empty version", module: "example.com/m", version: ""},
		{name: "newline in the module", module: "example.com/m\n", version: "v1.0.0"},
		{name: "dot dot in the module", module: "example.com/../m", version: "v1.0.0"},
		{name: "zero limit", module: "example.com/m", version: "v1.0.0", lim: func(l *Limits) { l.MaxEntries = 0 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lim := testLimits()
			if tt.lim != nil {
				tt.lim(&lim)
			}
			got, err := goZipHash(data, tt.module, tt.version, lim)
			if err == nil || got != "" {
				t.Errorf("got %q, %v; want an error", got, err)
			}
		})
	}
}

func TestGoZipHashStops(t *testing.T) {
	data := buildZip(t, zfile("example.com/m@v1.0.0/a.go", "1"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := GoZipHash(ctx, bytes.NewReader(data), int64(len(data)), "example.com/m", "v1.0.0", testLimits())
	if err == nil {
		t.Fatal("a canceled read returned no error")
	}
	stepClock(t)
	lim := testLimits()
	lim.MaxDuration = time.Second
	if _, err := goZipHash(data, "example.com/m", "v1.0.0", lim); kind(err) != "limit:"+LimitTime {
		t.Errorf("got %v, want limit %s", err, LimitTime)
	}
}

func TestHash1RefusesNewline(t *testing.T) {
	_, err := hash1([]fileSum{{name: "a"}, {name: "a\nb"}})
	if kind(err) != "rule:"+RuleNameControl {
		t.Errorf("got %v, want rule %s", err, RuleNameControl)
	}
}

func TestGoModHashOfEmptyFile(t *testing.T) {
	// The value is the "/go.mod" hash that dirhash.Hash1 gives for an empty go.mod.
	const want = "G7mAYYxgmS0lVkHyy2hEOLQCFB0DlQFTMLWggykrydY="
	if got := GoModHash(sha256.Sum256(nil)); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
