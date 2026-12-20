// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package pypi

import (
	"strconv"
	"strings"
)

// The media types of the simple API (https://packaging.python.org/en/latest/specifications/simple-repository-api/,
// "Content-Types"). text/html is the alias that clients of the HTML form from before PEP 691 read.
const (
	MediaJSON = "application/vnd.pypi.simple.v1+json"
	MediaHTML = "application/vnd.pypi.simple.v1+html"
	MediaText = "text/html"
)

// offer is a media type mirror can answer with, and the media ranges of an Accept header that name it exactly.
// The "latest" forms must be answered with the content type of the actual version.
type offer struct {
	media string
	names []string
}

// offers are in the order that breaks a tie of quality and specificity. text/html comes first: a client that
// sends only "*/*" may read nothing else, and pypi.org answers "*/*" with text/html and "application/*" with the
// HTML form (tested with curl on 2026-12-18). pip and uv name the JSON form with the highest quality.
var offers = []offer{
	{MediaText, []string{"text/html"}},
	{MediaHTML, []string{MediaHTML, "application/vnd.pypi.simple.latest+html"}},
	{MediaJSON, []string{MediaJSON, "application/vnd.pypi.simple.latest+json"}},
}

// maxAcceptRanges bounds the media ranges read from one Accept header. Starting value.
const maxAcceptRanges = 32

// negotiate picks the media type of a metadata answer from an Accept header (RFC 9110, section 12.5.1): the offer
// with the highest quality, where the most specific range that matches an offer gives its quality. A missing
// header counts as "*/*". When no offer has a quality above 0, the answer is text/html, the form every client
// of the simple API reads; the specification lets a server pick a default.
func negotiate(accept string) string {
	if strings.TrimSpace(accept) == "" {
		accept = "*/*"
	}
	ranges := strings.Split(accept, ",")
	if len(ranges) > maxAcceptRanges {
		ranges = ranges[:maxAcceptRanges]
	}
	best, bestQ, bestSpec := MediaText, 0, -1
	for _, o := range offers {
		q, spec := match(o, ranges)
		if q > bestQ || q == bestQ && q > 0 && spec > bestSpec {
			best, bestQ, bestSpec = o.media, q, spec
		}
	}
	return best
}

// match returns the quality, in thousandths, and the specificity of the most specific range that names o: 2 for
// the type itself, 1 for "type/*", 0 for "*/*". Specificity -1 means no range names o.
func match(o offer, ranges []string) (q, spec int) {
	spec = -1
	for _, r := range ranges {
		media, params, _ := strings.Cut(r, ";")
		media = strings.ToLower(strings.TrimSpace(media))
		s := specificity(o, media)
		if s <= spec {
			continue
		}
		rq, ok := quality(params)
		if !ok {
			continue
		}
		q, spec = rq, s
	}
	return q, spec
}

func specificity(o offer, media string) int {
	for _, n := range o.names {
		if media == n {
			return 2
		}
	}
	typ, _, _ := strings.Cut(o.media, "/")
	switch media {
	case typ + "/*":
		return 1
	case "*/*":
		return 0
	}
	return -1
}

// quality reads the q parameter: 0 to 1 with up to three decimals, 1 when it is missing. A range with an invalid
// q is skipped.
func quality(params string) (int, bool) {
	for _, p := range strings.Split(params, ";") {
		k, v, _ := strings.Cut(p, "=")
		if !strings.EqualFold(strings.TrimSpace(k), "q") {
			continue
		}
		return parseQ(strings.TrimSpace(v))
	}
	return 1000, true
}

// parseQ parses "0", "0.5", "1.000" and the like (RFC 9110, section 12.4.2) into thousandths.
func parseQ(v string) (int, bool) {
	whole, frac, _ := strings.Cut(v, ".")
	if (whole != "0" && whole != "1") || len(frac) > 3 {
		return 0, false
	}
	frac += strings.Repeat("0", 3-len(frac))
	n, err := strconv.Atoi(frac)
	if err != nil || frac[0] == '+' || frac[0] == '-' || whole == "1" && n != 0 {
		return 0, false
	}
	if whole == "1" {
		return 1000, true
	}
	return n, true
}
