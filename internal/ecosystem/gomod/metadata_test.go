// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package gomod

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

const (
	t1 = "2026-12-15T17:53:12Z"
	t2 = "2026-01-02T03:04:05.123Z"
)

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func metadata(t *testing.T, a *Adapter, f ecosystem.Fetcher, path string) (ecosystem.Metadata, error) {
	t.Helper()
	req, err := a.Parse("GET", path, "")
	if err != nil {
		t.Fatalf("Parse(%q): %v", path, err)
	}
	return a.Metadata(t.Context(), f, req)
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var ee *ecosystem.Error
	if !errors.As(err, &ee) || ee.Code != code {
		t.Fatalf("error = %v, want code %s", err, code)
	}
}

func TestMetadataList(t *testing.T) {
	f := newFakeFetcher()
	f.docs["example.com/m/@v/list"] = "v1.1.0\nv1.0.0 2020-01-01T00:00:00Z\n\nv1.0.0\nv2.0.0\nnot-a-version\n" +
		"v1.3.0\r\nv1.2.0-pre\nv1.4.0\nv1.5.0\n"
	f.docs["example.com/m/@v/v1.1.0.info"] = infoDoc("v1.1.0", t1)
	f.docs["example.com/m/@v/v1.0.0.info"] = infoDoc("v1.0.0", t2)
	f.docs["example.com/m/@v/v1.3.0.info"] = `{"Version":"v1.3.0","Time":"yesterday"}`
	f.docs["example.com/m/@v/v1.4.0.info"] = infoDoc("v1.0.0", t1)
	f.docs["example.com/m/@v/v1.5.0.info"] = `{"Version":"v1.5.0"}`
	md, err := metadata(t, New(Options{}), f, "example.com/m/@v/list")
	if err != nil {
		t.Fatal(err)
	}
	if string(md.Raw) != f.docs["example.com/m/@v/list"] {
		t.Errorf("Raw is not the upstream list")
	}
	want := []ecosystem.Version{
		{Package: "example.com/m", Version: "v1.1.0", Published: mustTime(t, t1)},
		{Package: "example.com/m", Version: "v1.0.0", Published: mustTime(t, t2)},
		{Package: "example.com/m", Version: "v1.3.0"},     // Time not RFC 3339
		{Package: "example.com/m", Version: "v1.2.0-pre"}, // no .info upstream
		{Package: "example.com/m", Version: "v1.4.0"},     // .info names another version
		{Package: "example.com/m", Version: "v1.5.0"},     // no Time
	}
	if !versionsEqual(md.Versions, want) {
		t.Fatalf("Versions =\n%+v\nwant\n%+v", md.Versions, want)
	}
	if n := len(f.called()); n != 7 {
		t.Errorf("fetched %d documents, want the list and 6 .info", n)
	}
}

func versionsEqual(a, b []ecosystem.Version) bool {
	return slices.EqualFunc(a, b, func(x, y ecosystem.Version) bool {
		return x.Package == y.Package && x.Version == y.Version && x.Published.Equal(y.Published) &&
			slices.EqualFunc(x.Files, y.Files, func(p, q ecosystem.File) bool {
				return p.Path == q.Path && p.Source == q.Source && slices.Equal(p.Hashes, q.Hashes)
			})
	})
}

func TestMetadataListErrors(t *testing.T) {
	big := strings.Repeat("v1.0.0\n", maxListBytes/7+1)
	var many strings.Builder
	for i := range maxListVersions + 1 {
		many.WriteString("v1.0." + strconv.Itoa(i) + "\n")
	}
	tests := []struct {
		name    string
		docs    map[string]string
		errs    map[string]error
		code    string
		wantErr error
	}{
		{name: "not found", code: ecosystem.CodeNotFound},
		{name: "broken", errs: map[string]error{"example.com/m/@v/list": errBroken}, wantErr: errBroken},
		{name: "too large", docs: map[string]string{"example.com/m/@v/list": big}, code: ecosystem.CodeSizeLimit},
		{name: "too many versions", docs: map[string]string{"example.com/m/@v/list": many.String()},
			code: ecosystem.CodeSizeLimit},
		{name: "info broken", docs: map[string]string{"example.com/m/@v/list": "v1.0.0\nv1.1.0\n"},
			errs: map[string]error{"example.com/m/@v/v1.1.0.info": errBroken}, wantErr: errBroken},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeFetcher()
			for k, v := range tt.docs {
				f.docs[k] = v
			}
			for k, v := range tt.errs {
				f.errs[k] = v
			}
			_, err := metadata(t, New(Options{}), f, "example.com/m/@v/list")
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("error = %v, want %v", err, tt.wantErr)
				}
				return
			}
			wantCode(t, err, tt.code)
		})
	}
}

func TestMetadataListInfoTooLarge(t *testing.T) {
	f := newFakeFetcher()
	f.docs["example.com/m/@v/list"] = "v1.0.0\n"
	f.docs["example.com/m/@v/v1.0.0.info"] = `{"Version":"v1.0.0","Pad":"` + strings.Repeat("x", maxInfoBytes) + `"}`
	md, err := metadata(t, New(Options{}), f, "example.com/m/@v/list")
	if err != nil {
		t.Fatal(err)
	}
	if len(md.Versions) != 1 || !md.Versions[0].Published.IsZero() {
		t.Fatalf("Versions = %+v, want one version without a time", md.Versions)
	}
}

func TestMetadataListCanceled(t *testing.T) {
	f := newFakeFetcher()
	f.docs["example.com/m/@v/list"] = "v1.0.0\nv1.1.0\n"
	a := New(Options{})
	req, err := a.Parse("GET", "example.com/m/@v/list", "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := a.Metadata(ctx, f, req); !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
}

// cancelingFetcher serves @v/list, ends the request at the first .info, and answers every .info with not found
// once the request ended, as a cache that does not watch the context would.
type cancelingFetcher struct {
	list   string
	cancel context.CancelFunc
	once   sync.Once
}

func (f *cancelingFetcher) Get(ctx context.Context, source, _ string) (io.ReadCloser, error) {
	if strings.HasSuffix(source, "/@v/list") {
		return io.NopCloser(strings.NewReader(f.list)), nil
	}
	f.once.Do(f.cancel)
	<-ctx.Done()
	return nil, fmt.Errorf("fake upstream: 404 for %s: %w", source, ecosystem.ErrNotFound)
}

// A request that ends while the .info documents are read fails, even when no single read failed: the versions it
// did not read would otherwise come back with no time, as if the upstream had none.
func TestMetadataListCanceledWithoutAFailedRead(t *testing.T) {
	var list strings.Builder
	for i := range 4 * infoWorkers {
		list.WriteString("v1.0." + strconv.Itoa(i) + "\n")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f := &cancelingFetcher{list: list.String(), cancel: cancel}
	a := New(Options{})
	req, err := a.Parse("GET", "example.com/m/@v/list", "")
	if err != nil {
		t.Fatal(err)
	}
	md, err := a.Metadata(ctx, f, req)
	if !errors.Is(err, context.Canceled) || md.Versions != nil {
		t.Fatalf("Metadata = %+v, %v; want context.Canceled and no versions", md.Versions, err)
	}
}

func TestMetadataListManyVersions(t *testing.T) {
	f := newFakeFetcher()
	var list strings.Builder
	for i := range 100 {
		v := "v1.0." + strconv.Itoa(i)
		list.WriteString(v + "\n")
		f.docs["example.com/m/@v/"+v+".info"] = infoDoc(v, t1)
	}
	f.docs["example.com/m/@v/list"] = list.String()
	md, err := metadata(t, New(Options{}), f, "example.com/m/@v/list")
	if err != nil {
		t.Fatal(err)
	}
	for i, v := range md.Versions {
		if v.Version != "v1.0."+strconv.Itoa(i) || !v.Published.Equal(mustTime(t, t1)) {
			t.Fatalf("version %d = %+v", i, v)
		}
	}
}

// Hash values in the form of the checksum database: base64 of a SHA-256.
var (
	zipH1 = h1Of("zip")
	modH1 = h1Of("mod")
)

func h1Of(s string) string {
	sum := sha256.Sum256([]byte(s))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func TestMetadataVersion(t *testing.T) {
	const enc = "github.com/!burnt!sushi/toml/@v/v1.3.2"
	record := "github.com/BurntSushi/toml v1.3.2 h1:" + zipH1 + "\n" +
		"github.com/BurntSushi/toml v1.3.2/go.mod h1:" + modH1 + "\n"
	files := func(withHashes bool) []ecosystem.File {
		mod := ecosystem.File{Path: enc + ".mod", Source: enc + ".mod"}
		zip := ecosystem.File{Path: enc + ".zip", Source: enc + ".zip"}
		if withHashes {
			mod.Hashes = []ecosystem.Hash{{Algorithm: HashMod, Value: modH1}}
			zip.Hashes = []ecosystem.Hash{{Algorithm: HashZip, Value: zipH1}}
		}
		return []ecosystem.File{mod, zip}
	}
	tests := []struct {
		name   string
		sums   Sums
		path   string
		hashes bool
		files  bool
	}{
		{"info without sums", nil, enc + ".info", false, false},
		// A .info request has no files, so the checksum database is not asked, and a broken one does not matter.
		{"info does not ask the checksum database", fakeSums{err: errBroken}, enc + ".info", false, false},
		{"zip with sums", fakeSums{records: map[string]string{"github.com/BurntSushi/toml@v1.3.2": record}},
			enc + ".zip", true, true},
		{"mod with sums", fakeSums{records: map[string]string{"github.com/BurntSushi/toml@v1.3.2": record}},
			enc + ".mod", true, true},
		{"zip without sums", nil, enc + ".zip", false, true},
		{"no record", fakeSums{records: map[string]string{}}, enc + ".zip", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeFetcher()
			f.docs[enc+".info"] = infoDoc("v1.3.2", t1)
			md, err := metadata(t, New(Options{Sums: tt.sums}), f, tt.path)
			if err != nil {
				t.Fatal(err)
			}
			want := []ecosystem.Version{{Package: "github.com/BurntSushi/toml", Version: "v1.3.2",
				Published: mustTime(t, t1)}}
			if tt.files {
				want[0].Files = files(tt.hashes)
			}
			if !versionsEqual(md.Versions, want) {
				t.Fatalf("Versions =\n%+v\nwant\n%+v", md.Versions, want)
			}
			if string(md.Raw) != f.docs[enc+".info"] {
				t.Errorf("Raw is not the upstream .info")
			}
			if calls := f.called(); !slices.Equal(calls, []string{enc + ".info"}) {
				t.Errorf("fetched %v, want only the .info", calls)
			}
		})
	}
}

func TestMetadataVersionErrors(t *testing.T) {
	const p = "example.com/m/@v/v1.0.0"
	tests := []struct {
		name    string
		info    string
		infoErr error
		sums    Sums
		code    string
		wantErr error
	}{
		{name: "not found", code: ecosystem.CodeNotFound},
		{name: "broken", infoErr: errBroken, wantErr: errBroken},
		{name: "not JSON", info: "<html>", code: ecosystem.CodeUpstreamUnavailable},
		{name: "array", info: "[]", code: ecosystem.CodeUpstreamUnavailable},
		{name: "null", info: "null", code: ecosystem.CodeUpstreamUnavailable},
		{name: "other version", info: infoDoc("v1.0.1", t1), code: ecosystem.CodeUpstreamUnavailable},
		{name: "bad time", info: `{"Version":"v1.0.0","Time":"2026-12-15"}`, code: ecosystem.CodeUpstreamUnavailable},
		{name: "trailing data", info: infoDoc("v1.0.0", t1) + "{}", code: ecosystem.CodeUpstreamUnavailable},
		{name: "too large", info: strings.Repeat(" ", maxInfoBytes+1), code: ecosystem.CodeSizeLimit},
		{name: "sums broken", info: infoDoc("v1.0.0", t1), sums: fakeSums{err: errBroken}, wantErr: errBroken},
		{name: "sums invalid", info: infoDoc("v1.0.0", t1),
			sums: fakeSums{records: map[string]string{"example.com/m@v1.0.0": "garbage"}},
			code: ecosystem.CodeUpstreamUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeFetcher()
			if tt.info != "" {
				f.docs[p+".info"] = tt.info
			}
			if tt.infoErr != nil {
				f.errs[p+".info"] = tt.infoErr
			}
			_, err := metadata(t, New(Options{Sums: tt.sums}), f, p+".zip")
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("error = %v, want %v", err, tt.wantErr)
				}
				return
			}
			wantCode(t, err, tt.code)
		})
	}
}

func TestMetadataLatest(t *testing.T) {
	const pseudo, pseudoT = "v0.0.0-20191109021931-daa7c04131f5", "2019-11-09T02:19:31Z"
	tests := []struct {
		name      string
		docs      map[string]string
		versions  []string
		published string // empty for a zero time
		code      string
	}{
		{name: "from list", docs: map[string]string{
			"example.com/m/@v/list": "v1.0.0\n", "example.com/m/@v/v1.0.0.info": infoDoc("v1.0.0", t1),
			"example.com/m/@latest": infoDoc("v9.9.9", t1)}, versions: []string{"v1.0.0"}, published: t1},
		{name: "empty list", docs: map[string]string{
			"example.com/m/@v/list": "", "example.com/m/@latest": infoDoc(pseudo, pseudoT)},
			versions: []string{pseudo}, published: pseudoT},
		{name: "no list", docs: map[string]string{"example.com/m/@latest": infoDoc(pseudo, pseudoT)},
			versions: []string{pseudo}, published: pseudoT},
		{name: "pseudo-version with another time", docs: map[string]string{
			"example.com/m/@latest": infoDoc(pseudo, t1)}, versions: []string{pseudo}},
		{name: "nothing", code: ecosystem.CodeNotFound},
		{name: "invalid latest", docs: map[string]string{"example.com/m/@latest": "{"},
			code: ecosystem.CodeUpstreamUnavailable},
		{name: "latest of other major", docs: map[string]string{"example.com/m/@latest": infoDoc("v2.0.0", t1)},
			code: ecosystem.CodeUpstreamUnavailable},
		{name: "latest not canonical", docs: map[string]string{"example.com/m/@latest": infoDoc("master", t1)},
			code: ecosystem.CodeUpstreamUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeFetcher()
			for k, v := range tt.docs {
				f.docs[k] = v
			}
			md, err := metadata(t, New(Options{}), f, "example.com/m/@latest")
			if tt.code != "" {
				wantCode(t, err, tt.code)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var want time.Time
			if tt.published != "" {
				want = mustTime(t, tt.published)
			}
			var got []string
			for _, v := range md.Versions {
				got = append(got, v.Version)
				if !v.Published.Equal(want) {
					t.Errorf("%s: Published = %v, want %v", v.Version, v.Published, want)
				}
			}
			if !slices.Equal(got, tt.versions) {
				t.Fatalf("versions = %v, want %v", got, tt.versions)
			}
		})
	}
}

// TestMetadataPseudoTime checks that an upstream cannot shorten the cooldown of a pseudo-version with a later
// Time: the version keeps a zero time and is blocked with publish-time-missing.
func TestMetadataPseudoTime(t *testing.T) {
	const (
		pseudo = "v1.2.4-0.20191109021931-daa7c04131f5"
		enc    = "example.com/m/@v/" + pseudo
		right  = "2019-11-09T02:19:31Z"
	)
	tests := []struct {
		name, path, time, want string
	}{
		{"list, right time", "example.com/m/@v/list", right, right},
		{"list, later time", "example.com/m/@v/list", t1, ""},
		{"zip, right time", enc + ".zip", right, right},
		{"zip, later time", enc + ".zip", t1, ""},
		{"info, one second later", enc + ".info", "2019-11-09T02:19:32Z", ""},
		{"info, fraction of a second", enc + ".info", "2019-11-09T02:19:31.5Z", ""},
		{"info, same time in another zone", enc + ".info", "2019-11-09T03:19:31+01:00", right},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeFetcher()
			f.docs["example.com/m/@v/list"] = pseudo + "\n"
			f.docs[enc+".info"] = infoDoc(pseudo, tt.time)
			md, err := metadata(t, New(Options{}), f, tt.path)
			if err != nil {
				t.Fatal(err)
			}
			var want time.Time
			if tt.want != "" {
				want = mustTime(t, tt.want)
			}
			if len(md.Versions) != 1 || !md.Versions[0].Published.Equal(want) {
				t.Fatalf("Versions = %+v, want one with time %v", md.Versions, want)
			}
		})
	}
}

func TestParseInfoPseudoTime(t *testing.T) {
	const v = "v2.0.0-20200722182040-012345abcdef+incompatible"
	if _, err := parseInfo([]byte(infoDoc(v, "2020-07-22T18:20:40Z")), v); err != nil {
		t.Fatalf("right time: %v", err)
	}
	in, err := parseInfo([]byte(infoDoc(v, "2026-12-18T00:00:00Z")), v)
	if !errors.Is(err, errPseudoTime) || in.Version != v || !in.Time.IsZero() {
		t.Fatalf("later time: %+v, %v; want the version, a zero time, and errPseudoTime", in, err)
	}
	if _, err := parseInfo([]byte(`{"Version":"`+v+`"}`), v); !errors.Is(err, errPseudoTime) {
		t.Fatalf("no time: %v, want errPseudoTime", err)
	}
}

func TestMetadataLatestListBroken(t *testing.T) {
	f := newFakeFetcher()
	f.errs["example.com/m/@v/list"] = errBroken
	if _, err := metadata(t, New(Options{}), f, "example.com/m/@latest"); !errors.Is(err, errBroken) {
		t.Fatalf("error = %v, want %v", err, errBroken)
	}
}
