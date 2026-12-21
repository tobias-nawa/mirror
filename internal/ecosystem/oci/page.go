// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oci

import (
	"net/url"
	"strconv"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

var _ ecosystem.Pager = (*Adapter)(nil)

// maxPage bounds the n of a tag list request. Starting value: 10,000 tags of 128 characters fit in maxTagList.
const maxPage = 10000

// PageQuery checks the query of a tag list request: n, a number of tags from 1 to 10,000, and last, a tag, each at
// most once and nothing else (OCI distribution specification, "Listing Tags"). It returns them rebuilt as "n=<n>" and
// "last=<tag>", joined by "&", for the upstream. Every other request ignores its query, as the routes it does not
// page have no parameter that mirror passes on.
func (a *Adapter) PageQuery(req ecosystem.Request, rawQuery string) (string, error) {
	if req.Form != formTags {
		return "", nil
	}
	q, ok := pageQuery(rawQuery)
	if !ok {
		return "", ecosystem.Errorf(ecosystem.CodeNotFound, "the query of a tag list takes n, a number from 1 to "+
			"%d, and last, a tag, each at most once", maxPage)
	}
	return q, nil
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

// nextPage reads the Link header of a tag list answer of the upstream: a link with rel="next" to the tag list of
// the same repository. It returns the query of that link, checked and rebuilt like a query of a client, so the
// client asks mirror for the next page and never the upstream. Any other header names no next page.
func nextPage(link string, t target) string {
	target, params, ok := strings.Cut(link, ";")
	target = strings.TrimSpace(target)
	if !ok || !strings.HasPrefix(target, "<") || !strings.HasSuffix(target, ">") || !relNext(params) {
		return ""
	}
	u, err := url.Parse(target[1 : len(target)-1])
	if err != nil || !strings.HasSuffix(u.Path, "/v2/"+t.repo+"/"+endTags) || u.RawQuery == "" {
		return ""
	}
	q, ok := pageQuery(u.RawQuery)
	if !ok {
		return ""
	}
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
