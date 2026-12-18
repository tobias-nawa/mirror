// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package nuget

import (
	"context"
	"errors"
	"io"
	"strconv"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Every failure of the upstream has a code, and the text of an upstream document never reaches the message.
func TestMetadataErrors(t *testing.T) {
	index := upHive + "newtonsoft.json/index.json"
	page1 := pageURL("Newtonsoft.Json", "12.0.1", "13.0.2")
	sizeErr := ecosystem.Errorf(ecosystem.CodeSizeLimit, "too large")
	tests := []struct {
		name   string
		paged  bool
		change func(f *fakeFetcher)
		path   string
		code   string
		err    error
	}{
		{"no service index", false, func(f *fakeFetcher) { delete(f.docs, "index.json") }, "",
			ecosystem.CodeUpstreamUnavailable, nil},
		{"broken service index", false, func(f *fakeFetcher) { f.docs["index.json"] = "<html>secret</html>" }, "",
			ecosystem.CodeUpstreamUnavailable, nil},
		{"service index fails", false, func(f *fakeFetcher) { f.errs["index.json"] = errBroken }, "", "", errBroken},
		{"service index too large", false, func(f *fakeFetcher) { f.errs["index.json"] = sizeErr }, "",
			ecosystem.CodeSizeLimit, nil},
		{"gzip", false, func(f *fakeFetcher) { f.docs[index] = "\x1f\x8b\x08\x00" }, "", ecosystem.CodeUpstreamUnavailable,
			errCompressed},
		{"no package", false, func(f *fakeFetcher) { delete(f.docs, index) }, "", ecosystem.CodeNotFound, nil},
		{"registration fails", false, func(f *fakeFetcher) { f.errs[index] = errBroken }, "", "", errBroken},
		{"registration not an object", false, func(f *fakeFetcher) { f.docs[index] = "[secret]" }, "",
			ecosystem.CodeUpstreamUnavailable, errNotObject},
		{"registration without items", false, func(f *fakeFetcher) { f.docs[index] = `{"count":0}` }, "",
			ecosystem.CodeUpstreamUnavailable, errItems},
		{"page without URL", false, func(f *fakeFetcher) { f.docs[index] = `{"items":[{"@id":"x"}]}` }, "",
			ecosystem.CodeUpstreamUnavailable, errPageURL},
		{"page items not a list", false, func(f *fakeFetcher) { f.docs[index] = `{"items":[{"items":{}}]}` }, "",
			ecosystem.CodeUpstreamUnavailable, errItems},
		{"too many pages", false, func(f *fakeFetcher) {
			f.docs[index] = `{"items":[` + strings.Repeat(`{"items":[]},`, maxPages) + `{"items":[]}]}`
		}, "", ecosystem.CodeSizeLimit, nil},
		{"empty registration", false, func(f *fakeFetcher) { f.docs[index] = `{"items":[]}` }, "",
			ecosystem.CodeNotFound, nil},
		{"no usable version", false, func(f *fakeFetcher) { f.docs[index] = `{"items":[{"items":[{},7]}]}` }, "",
			ecosystem.CodeUpstreamUnavailable, nil},
		{"page missing", true, func(f *fakeFetcher) { delete(f.docs, page1) }, "", ecosystem.CodeUpstreamUnavailable,
			ecosystem.ErrNotFound},
		{"page fails", true, func(f *fakeFetcher) { f.errs[page1] = errBroken }, "", "", errBroken},
		{"page without items", true, func(f *fakeFetcher) { f.docs[page1] = `{"@id":"` + page1 + `"}` }, "",
			ecosystem.CodeUpstreamUnavailable, errPageURL},
		{"page too large", true, func(f *fakeFetcher) { f.errs[page1] = sizeErr }, "", ecosystem.CodeSizeLimit, nil},
		{"version missing", false, nil, "flat/newtonsoft.json/1.0.0/newtonsoft.json.1.0.0.nupkg", ecosystem.CodeNotFound,
			nil},
		{"catalog leaf fails", false, func(f *fakeFetcher) { f.errs[catalogURL("Newtonsoft.Json", "13.0.3")] = errBroken },
			"flat/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg", "", errBroken},
		{"catalog leaf not JSON", false, func(f *fakeFetcher) { f.docs[catalogURL("Newtonsoft.Json", "13.0.3")] = "x" },
			"flat/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg", ecosystem.CodeUpstreamUnavailable, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newtonsoft(t)
			if tt.paged {
				f = pagedNewtonsoft(t)
			}
			if tt.change != nil {
				tt.change(f)
			}
			checkMetadataError(t, f, tt.path, tt.code, tt.err)
		})
	}
}

// checkMetadataError checks that Metadata of path fails with code and err, either left out when empty, and that
// the message holds no upstream text.
func checkMetadataError(t *testing.T, f *fakeFetcher, path, code string, want error) {
	t.Helper()
	a := newAdapter(t)
	if path == "" {
		path = "flat/newtonsoft.json/index.json"
	}
	_, err := a.Metadata(t.Context(), f, parse(t, a, path))
	if err == nil {
		t.Fatal("Metadata succeeded")
	}
	if code != "" {
		wantCode(t, err, code)
	}
	if want != nil && !errors.Is(err, want) {
		t.Errorf("error %v, want %v", err, want)
	}
	var ee *ecosystem.Error
	if errors.As(err, &ee) && strings.Contains(ee.Msg, "secret") {
		t.Errorf("message %q holds upstream text", ee.Msg)
	}
}

// Leaves that mirror cannot use are left out; a version listed twice is left out in both forms, and a request for
// it is an upstream error, not a missing version.
func TestMetadataLeaves(t *testing.T) {
	id := "Newtonsoft.Json"
	other := vOld
	other.extra = map[string]any{"id": "Other.Package"}
	noContent := leafObj(id, ver{v: "11.0.1", published: vOld.published})
	noContent["packageContent"] = "file:///etc/passwd"
	badVersion := ver{v: "latest", published: vOld.published}
	dup := ver{v: "13.0.3+build.7", published: vCurrent.published}
	upper := ver{v: "14.0.1-BETA2", published: vBeta.published}
	page := inlinePage(id, vCurrent, dup, badVersion, upper)
	page["items"] = append(page["items"].([]any), noContent, leafObj(id, other), map[string]any{"catalogEntry": "x"},
		"text")
	page["lower"] = "11.0.1"
	f := newFakeFetcher()
	f.docs["index.json"] = serviceDoc("RegistrationsBaseUrl/3.6.0", upHive)
	f.docs[upHive+"newtonsoft.json/index.json"] = indexDoc(t, page)
	a := newAdapter(t)
	md, err := a.Metadata(t.Context(), f, parse(t, a, "flat/newtonsoft.json/index.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(md.Versions) != 1 || md.Versions[0].Version != "14.0.1-beta2" {
		t.Errorf("versions %+v, want 14.0.1-beta2 only", md.Versions)
	}
	for _, v := range []string{"13.0.3", "11.0.1"} {
		_, err := a.Metadata(t.Context(), f, parse(t, a, "flat/newtonsoft.json/"+v+"/newtonsoft.json."+v+".nupkg"))
		wantCode(t, err, ecosystem.CodeUpstreamUnavailable)
	}
	_, err = a.Metadata(t.Context(), f, parse(t, a, "flat/newtonsoft.json/12.0.1/newtonsoft.json.12.0.1.nupkg"))
	wantCode(t, err, ecosystem.CodeNotFound)
}

// The pages of one package together may hold maxTotalBytes; more is a size-limit error.
func TestMetadataTotalSize(t *testing.T) {
	id := "Newtonsoft.Json"
	f := newtonsoft(t)
	big := ver{v: "1.0.0", published: vOld.published, extra: map[string]any{"description": strings.Repeat("x", 1<<20)}}
	doc := marshal(t, inlinePage(id, big)) // one string, shared by every page
	var refs []map[string]any
	for i := range maxTotalBytes>>20 + 1 {
		lower := "1.0." + strconv.Itoa(i)
		refs = append(refs, refPage(id, lower, lower, 1))
		f.docs[pageURL(id, lower, lower)] = doc
	}
	f.docs[upHive+"newtonsoft.json/index.json"] = indexDoc(t, refs...)
	a := newAdapter(t)
	_, err := a.Metadata(t.Context(), f, parse(t, a, "flat/newtonsoft.json/index.json"))
	wantCode(t, err, ecosystem.CodeSizeLimit)
	if !strings.Contains(err.Error(), "larger than") {
		t.Errorf("error %v", err)
	}
}

// A request whose fields differ from its path is refused before any upstream is asked.
func TestMetadataReparse(t *testing.T) {
	a := newAdapter(t)
	f := newtonsoft(t)
	req := parse(t, a, "flat/newtonsoft.json/index.json")
	req.Package = "other"
	if _, err := a.Metadata(t.Context(), f, req); err == nil || len(f.calls) != 0 {
		t.Errorf("Metadata = %v, calls %v", err, f.calls)
	}
}

// More versions than maxLeaves, on one page or on several, is a size-limit error in Metadata and in Render.
func TestTooManyLeaves(t *testing.T) {
	half := strings.TrimSuffix(strings.Repeat("{},", maxLeaves/2+1), ",")
	split := `{"items":[{"items":[` + half + `]},{"items":[` + half + `]}]}`
	one := `{"items":[{"items":[` + half + "," + half + `]}]}`
	a := newAdapter(t)
	for _, doc := range []string{split, one} {
		for _, path := range []string{"flat/newtonsoft.json/index.json",
			"flat/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg"} {
			f := newtonsoft(t)
			f.docs[upHive+"newtonsoft.json/index.json"] = doc
			_, err := a.Metadata(t.Context(), f, parse(t, a, path))
			wantCode(t, err, ecosystem.CodeSizeLimit)
		}
	}
	md := ecosystem.Metadata{Raw: []byte(split)}
	err := a.Render(io.Discard, parse(t, a, "flat/newtonsoft.json/index.json"), md, nil, mirrorURL)
	if !errors.Is(err, errTooMany) {
		t.Errorf("Render = %v, want %v", err, errTooMany)
	}
}

// More edge cases of the upstream documents.
func TestMetadataEdges(t *testing.T) {
	a := newAdapter(t)
	index := upHive + "newtonsoft.json/index.json"
	pkgPath := "flat/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg"

	f := newtonsoft(t)
	f.readErrs[index] = errBroken
	if _, err := a.Metadata(t.Context(), f, parse(t, a, pkgPath)); !errors.Is(err, errBroken) {
		t.Errorf("a body that fails: %v", err)
	}

	f = newtonsoft(t)
	f.docs[index] = `{"items":[7]}`
	_, err := a.Metadata(t.Context(), f, parse(t, a, pkgPath))
	wantCode(t, err, ecosystem.CodeUpstreamUnavailable)

	// A page whose bounds are not versions may hold any version.
	f = pagedNewtonsoft(t)
	f.docs[index] = indexDoc(t, refPage("Newtonsoft.Json", "x", "13.0.2", 2),
		refPage("Newtonsoft.Json", "13.0.3", "13.0.3", 1))
	f.docs[pageURL("Newtonsoft.Json", "x", "13.0.2")] = f.docs[pageURL("Newtonsoft.Json", "12.0.1", "13.0.2")]
	if _, err := a.Metadata(t.Context(), f, parse(t, a, pkgPath)); err != nil {
		t.Fatal(err)
	}
	if !f.asked(pageURL("Newtonsoft.Json", "x", "13.0.2")) {
		t.Error("the page without usable bounds was not read")
	}

	// A page that fails stops the others.
	f = pagedNewtonsoft(t)
	f.errs[pageURL("Newtonsoft.Json", "13.0.3", "13.0.3")] = errBroken
	if _, err := a.Metadata(t.Context(), f, parse(t, a, pkgPath)); !errors.Is(err, errBroken) {
		t.Errorf("a page that fails: %v", err)
	}
	var refs []map[string]any
	f = newtonsoft(t)
	for i := range 4 * maxParallel {
		v := "1.0." + strconv.Itoa(i)
		refs = append(refs, refPage("Newtonsoft.Json", v, v, 1))
		f.errs[pageURL("Newtonsoft.Json", v, v)] = errBroken
	}
	f.docs[index] = indexDoc(t, refs...)
	if _, err := a.Metadata(t.Context(), f, parse(t, a, "flat/newtonsoft.json/index.json")); !errors.Is(err, errBroken) {
		t.Errorf("pages that fail: %v", err)
	}

	// A version that is not a string, or longer than a version can be, is left out.
	f = newtonsoft(t)
	long := ver{v: "1.0.0-" + strings.Repeat("a", maxVersionLen), published: vOld.published}
	num := vOld
	num.extra = map[string]any{"version": 12}
	f.docs[index] = indexDoc(t, inlinePage("Newtonsoft.Json", vCurrent, long, num))
	md, err := a.Metadata(t.Context(), f, parse(t, a, "flat/newtonsoft.json/index.json"))
	if err != nil || len(md.Versions) != 1 {
		t.Errorf("Metadata = %+v, %v", md.Versions, err)
	}

	// A cancelled request reads nothing more.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := a.Metadata(ctx, pagedNewtonsoft(t), parse(t, a, "flat/newtonsoft.json/index.json")); err == nil {
		t.Error("Metadata succeeded after the request was cancelled")
	}
}

// A leaf outside the bounds of its page could hide a second leaf of one version from a request for that version,
// which reads only the pages whose bounds hold it. Such a registration is unusable for every request.
func TestMetadataLeafOutsideBounds(t *testing.T) {
	good := ver{v: "1.0.0", published: "2020-01-01T00:00:00+00:00"}
	evil := ver{v: "1.0.0+evil", published: "2020-01-01T00:00:00+00:00"}
	paged := func(f *fakeFetcher) {
		f.docs[upHive+"newtonsoft.json/index.json"] = indexDoc(t, refPage("Newtonsoft.Json", "1.0.0", "1.0.0", 1),
			refPage("Newtonsoft.Json", "2.0.0", "3.0.0", 1))
		f.docs[pageURL("Newtonsoft.Json", "1.0.0", "1.0.0")] = marshal(t,
			map[string]any{"items": []any{leafObj("Newtonsoft.Json", good)}})
		f.docs[pageURL("Newtonsoft.Json", "2.0.0", "3.0.0")] = marshal(t,
			map[string]any{"items": []any{leafObj("Newtonsoft.Json", evil)}})
		f.docs[catalogURL("Newtonsoft.Json", "1.0.0")] = catalogDoc(t, "Newtonsoft.Json", "1.0.0", good.published, nil)
	}
	inline := func(f *fakeFetcher) {
		p := inlinePage("Newtonsoft.Json", vOld, vCurrent)
		p["upper"] = "12.0.1"
		f.docs[upHive+"newtonsoft.json/index.json"] = indexDoc(t, p)
	}
	for name, change := range map[string]func(*fakeFetcher){"paged": paged, "inline": inline} {
		for _, path := range []string{"flat/newtonsoft.json/index.json", "registration/newtonsoft.json/index.json",
			"flat/newtonsoft.json/1.0.0/newtonsoft.json.1.0.0.nupkg"} {
			f := newtonsoft(t)
			change(f)
			t.Run(name+" "+path, func(t *testing.T) {
				checkMetadataError(t, f, path, ecosystem.CodeUpstreamUnavailable, errBounds)
			})
		}
	}
}
