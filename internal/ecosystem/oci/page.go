// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oci

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

var _ ecosystem.Pager = (*Adapter)(nil)

// maxPage bounds the n of a tag list request. Starting value: 10,000 tags of 128 characters fit in maxTagList.
const maxPage = 10000

// PageQuery checks the query of a request that pages. A tag list takes n, a number of tags from 1 to 10,000, and
// last, a tag, each at most once and nothing else (OCI distribution specification, "Listing Tags"); they are rebuilt
// as "n=<n>" and "last=<tag>", joined by "&", for the upstream. The referrers take the artifactType filter and the
// parameters of the next page, which the registry chooses ("Listing Referrers"); referrerQuery bounds them. Every
// other request ignores its query, as the routes it does not page have no parameter that mirror passes on.
func (a *Adapter) PageQuery(req ecosystem.Request, rawQuery string) (string, error) {
	switch req.Form {
	case formTags:
		q, ok := pageQuery(rawQuery)
		if !ok {
			return "", ecosystem.Errorf(ecosystem.CodeNotFound, "the query of a tag list takes n, a number from 1 "+
				"to %d, and last, a tag, each at most once", maxPage)
		}
		return q, nil
	case formReferrers:
		q, ok := referrerQuery(rawQuery)
		if !ok {
			return "", ecosystem.Errorf(ecosystem.CodeNotFound, "the query of the referrers takes at most %d "+
				"parameters, each once, with a value of at most %d printable characters", maxReferrerParams,
				maxReferrerValue)
		}
		return q, nil
	}
	return "", nil
}

// Limits of a query of the referrers. Starting values: artifactType is a media type, at most 255 characters
// (RFC 6838, section 4.2), and a registry pages with one or two parameters of its own.
const (
	maxReferrerParams = 4
	maxReferrerValue  = 255
	maxReferrerQuery  = 1024
)

// referrerKey is the form of a parameter name of a referrers query.
var referrerKey = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,31}$`)

// referrerQuery checks a query of the referrers and returns it rebuilt by url.Values.Encode, or false. The values
// are opaque to mirror, so they are bounded and escaped, never read.
func referrerQuery(rawQuery string) (string, bool) {
	if rawQuery == "" {
		return "", true
	}
	values, err := url.ParseQuery(rawQuery)
	if err != nil || len(rawQuery) > maxReferrerQuery || len(values) > maxReferrerParams {
		return "", false
	}
	for key, vs := range values {
		if len(vs) != 1 || !referrerKey.MatchString(key) || len(vs[0]) > maxReferrerValue ||
			strings.IndexFunc(vs[0], func(r rune) bool { return r <= ' ' || r > '~' }) >= 0 {
			return "", false
		}
	}
	return values.Encode(), true
}

// pageQuery checks a query of n and last and returns it rebuilt, or false.
func pageQuery(rawQuery string) (string, bool) {
	if rawQuery == "" {
		return "", true
	}
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "", false
	}
	var parts []string
	for key, vs := range values {
		if len(vs) != 1 || key != "n" && key != "last" {
			return "", false
		}
	}
	if n := values.Get("n"); values.Has("n") {
		v, err := strconv.Atoi(n)
		if err != nil || v < 1 || v > maxPage || strconv.Itoa(v) != n {
			return "", false
		}
		parts = append(parts, "n="+n)
	}
	if last := values.Get("last"); values.Has("last") {
		if !tagPattern.MatchString(last) {
			return "", false
		}
		parts = append(parts, "last="+last)
	}
	return strings.Join(parts, "&"), true
}

// nextPage reads the Link header of a page of the upstream: the link with rel="next" to the same path, the tag list
// or the referrers of t, among the links the header lists, separated by "," (RFC 8288, section 3). It returns the
// query of that link, checked and rebuilt like a query of a client, so the client asks mirror for the next page and
// never the upstream. A header without such a link, or with a next link that fails a check, names no next page.
func nextPage(link string, t target) string {
	for _, one := range strings.Split(link, ",") {
		ref, params, ok := strings.Cut(one, ";")
		ref = strings.TrimSpace(ref)
		if ok && strings.HasPrefix(ref, "<") && strings.HasSuffix(ref, ">") && relNext(params) {
			return nextQuery(ref[1:len(ref)-1], t)
		}
	}
	return ""
}

// nextQuery returns the checked query of ref, a link to the path of t, or "" for any other link.
func nextQuery(ref string, t target) string {
	u, err := url.Parse(ref)
	if err != nil || !strings.HasSuffix(u.Path, "/v2/"+t.path()) || u.RawQuery == "" {
		return ""
	}
	check := pageQuery
	if t.end == endReferrers {
		check = referrerQuery
	}
	q, _ := check(u.RawQuery)
	return q
}

// relNext reports whether the parameters of a link are rel="next" and nothing else of rel (RFC 8288, section 3).
func relNext(params string) bool {
	for _, p := range strings.Split(params, ";") {
		name, value, _ := strings.Cut(strings.TrimSpace(p), "=")
		if strings.EqualFold(name, "rel") {
			return strings.Trim(value, `"`) == "next"
		}
	}
	return false
}
