// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package i18n

import "strings"

// Tag is a language of the UI. The zero value is English.
type Tag uint8

// The languages of the UI. English is the source language and the fallback.
const (
	English Tag = iota
	German
	numTags
)

var tagNames = [numTags]string{English: "en", German: "de"}

// ownNames are the names of the languages in themselves, for the language menu: a reader who cannot read the
// current language still finds their own (docs/concepts/13-languages.md, "A user's choice").
var ownNames = [numTags]string{English: "English", German: "Deutsch"}

// Name returns the name of the language in that language. A value outside the known languages names English.
func (t Tag) Name() string {
	if t >= numTags {
		return ownNames[English]
	}
	return ownNames[t]
}

// String returns the BCP 47 tag of the language: "en" or "de". A value outside the known languages prints as "en",
// because every lookup falls back to English for it.
func (t Tag) String() string {
	if t >= numTags {
		return tagNames[English]
	}
	return tagNames[t]
}

// Limits for an Accept-Language header, which comes from the client and is hostile. Browsers send a handful of
// entries in well under 200 bytes; the limits bound the work per request far above that.
const (
	maxHeaderLen = 1024
	maxEntries   = 32
)

// Match picks the UI language for an Accept-Language header (RFC 9110, section 12.5.4). The entry with the highest
// q-value that names a known language wins; on a tie the earlier entry wins. A regional range falls back to its
// language ("de-AT" -> German), and "*" means English. Entries with q=0 are skipped. A header that is longer than
// 1024 bytes, has more than 32 entries, or breaks the grammar is ignored as a whole, and Match returns English.
func Match(header string) Tag {
	if len(header) > maxHeaderLen || strings.Count(header, ",") >= maxEntries {
		return English
	}
	best, bestQ := English, 0
	for _, entry := range strings.Split(header, ",") {
		entry = trimOWS(entry)
		if entry == "" {
			// RFC 9110, section 5.6.1: a recipient accepts empty list elements.
			continue
		}
		lang, q, ok := parseEntry(entry)
		if !ok {
			return English
		}
		if q <= bestQ {
			continue
		}
		if t, known := matchRange(lang); known {
			best, bestQ = t, q
		}
	}
	return best
}

// ParseTag reads a language tag that a user chose, for example from a setting or a cookie. It accepts a known
// language and its regional forms ("de", "de-AT", "DE-at") and reports false for anything else, with English.
func ParseTag(s string) (Tag, bool) {
	if s == "*" || len(s) > maxHeaderLen || !validRange(s) {
		return English, false
	}
	return matchRange(s)
}

// parseEntry splits one element of the header into its language range and its weight in thousandths. The grammar is
// language-range [ OWS ";" OWS "q=" qvalue ], with no other parameters (RFC 9110, sections 12.4.2 and 12.5.4).
func parseEntry(entry string) (string, int, bool) {
	lang, weight, hasWeight := strings.Cut(entry, ";")
	lang = trimOWS(lang)
	if !validRange(lang) {
		return "", 0, false
	}
	if !hasWeight {
		return lang, 1000, true
	}
	weight = trimOWS(weight)
	if len(weight) < 2 || (weight[0] != 'q' && weight[0] != 'Q') || weight[1] != '=' {
		return "", 0, false
	}
	q, ok := parseQ(weight[2:])
	return lang, q, ok
}

// parseQ reads a qvalue: ( "0" [ "." 0*3DIGIT ] ) / ( "1" [ "." 0*3("0") ] ) (RFC 9110, section 12.4.2). It returns
// the value in thousandths, so that no floating point comparison decides the language.
func parseQ(s string) (int, bool) {
	whole, frac, _ := strings.Cut(s, ".")
	if (whole != "0" && whole != "1") || len(frac) > 3 {
		return 0, false
	}
	q := 0
	if whole == "1" {
		q = 1000
	}
	scale := 100
	for i := 0; i < len(frac); i++ {
		c := frac[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		q += int(c-'0') * scale
		scale /= 10
	}
	return q, q <= 1000
}

// validRange checks a language range: "*", or 1*8ALPHA *("-" 1*8alphanum) (RFC 4647, section 2.1).
func validRange(r string) bool {
	if r == "*" {
		return true
	}
	for i, sub := range strings.Split(r, "-") {
		if len(sub) < 1 || len(sub) > 8 {
			return false
		}
		for j := 0; j < len(sub); j++ {
			c := sub[j] | 0x20 // lower case for ASCII letters; digits keep their value
			isAlpha := c >= 'a' && c <= 'z'
			isDigit := sub[j] >= '0' && sub[j] <= '9'
			if !isAlpha && (i == 0 || !isDigit) {
				return false
			}
		}
	}
	return true
}

// matchRange maps a valid language range to a known language by its primary subtag, so that a regional form falls
// back to its language (RFC 4647, section 3.4).
func matchRange(r string) (Tag, bool) {
	if r == "*" {
		return English, true
	}
	primary, _, _ := strings.Cut(r, "-")
	for t := English; t < numTags; t++ {
		if strings.EqualFold(primary, tagNames[t]) {
			return t, true
		}
	}
	return English, false
}

// trimOWS removes optional white space, which is spaces and horizontal tabs (RFC 9110, section 5.6.3).
func trimOWS(s string) string {
	return strings.Trim(s, " \t")
}
