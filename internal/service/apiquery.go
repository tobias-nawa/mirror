// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Paging limits of docs/concepts/08-api.md, "Lists".
const (
	DefaultPageSize = 100
	MaxPageSize     = 500
	// maxCursor is the longest cursor a client may send: the schema bounds next_cursor and cursor to 512.
	maxCursor = 512
	// maxCursorPart bounds the sort key and the id inside a cursor, so a cursor stays under maxCursor in base64.
	maxCursorPart = 160
	cursorVersion = 1
	// maxQuery bounds the raw query of an API request; the header limit of the server bounds it too.
	maxQuery = 8 << 10
)

// Query is the query of an API request after the strict check: every parameter is one the operation knows, none
// is there twice, and each value is decoded as RFC 3986 says, so "+" is a plus sign and never a space
// (docs/concepts/08-api.md, "Package names in the query").
type Query struct {
	v map[string]string
}

// ParseQuery reads raw, the query without "?", and allows only the parameters in known. An unknown parameter, one
// that is there twice, a broken escape, or a value that is not UTF-8 or holds a control character is
// invalid-request: a misspelled filter would otherwise return every entry.
func ParseQuery(raw string, known ...string) (Query, error) {
	q := Query{v: map[string]string{}}
	if raw == "" {
		return q, nil
	}
	if len(raw) > maxQuery {
		return Query{}, NewProblem(ProblemInvalidRequest, "the query is longer than "+strconv.Itoa(maxQuery)+
			" bytes; send fewer parameters")
	}
	for _, part := range strings.Split(raw, "&") {
		k, v, ok := strings.Cut(part, "=")
		key, bad := unescape(k)
		if !ok || bad != "" || key == "" {
			return Query{}, NewProblem(ProblemInvalidRequest, "the query has a part that is not name=value; "+
				"write each parameter once as name=value")
		}
		if !slices.Contains(known, key) {
			// The name goes back to the client only when it has the form of a parameter of the API.
			if !paramName.MatchString(key) {
				return Query{}, NewProblem(ProblemInvalidRequest, "the query has a parameter that is not known for "+
					"this operation; check the names")
			}
			return Query{}, invalid(key, "the parameter is not known for this operation; check its spelling")
		}
		if _, dup := q.v[key]; dup {
			return Query{}, invalid(key, "the parameter is there twice; send it once")
		}
		val, bad := unescape(v)
		if bad != "" {
			return Query{}, invalid(key, bad)
		}
		q.v[key] = val
	}
	return q, nil
}

// paramName is the form of every query parameter of api/openapi.yaml.
var paramName = regexp.MustCompile(`^[a-z_]{1,32}$`)

// Why a query value is refused; fixed texts, so no text of the client goes back in a detail.
const (
	msgBadEscape = "a % is not followed by two hex digits"
	msgNotText   = "the value is not UTF-8 text without control characters"
)

// unescape decodes the %XX escapes of s. It leaves "+" as it is: form encoding would turn it into a space and
// change a version such as v2.0.0+incompatible. bad is "" for a value that decodes, and the reason otherwise.
func unescape(s string) (out, bad string) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '%' {
			b.WriteByte(c)
			continue
		}
		if i+2 >= len(s) || !isHexDigit(s[i+1]) || !isHexDigit(s[i+2]) {
			return "", msgBadEscape
		}
		n, _ := strconv.ParseUint(s[i+1:i+3], 16, 8)
		b.WriteByte(byte(n))
		i += 2
	}
	out = b.String()
	if !isText(out) {
		return "", msgNotText
	}
	return out, ""
}

// isText reports whether s is UTF-8 without control characters.
func isText(s string) bool { return utf8.ValidString(s) && strings.IndexFunc(s, isControl) < 0 }

func isHexDigit(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
}

func isControl(r rune) bool { return r < 0x20 || (r >= 0x7f && r < 0xa0) }

// Has reports whether the parameter is there.
func (q Query) Has(name string) bool {
	_, ok := q.v[name]
	return ok
}

// Text returns the parameter, "" when it is not there, after a check of its length in bytes and, when re is not
// nil, of its pattern.
func (q Query) Text(name string, maxLen int, re *regexp.Regexp) (string, error) {
	v, ok := q.v[name]
	switch {
	case !ok:
		return "", nil
	case v == "" || len(v) > maxLen:
		return "", invalid(name, "the value must have 1 to "+strconv.Itoa(maxLen)+" bytes")
	case re != nil && !re.MatchString(v):
		return "", invalid(name, "the value has the wrong form")
	}
	return v, nil
}

// Enum returns the parameter, which must be one of values, or def when it is not there.
func (q Query) Enum(name, def string, values ...string) (string, error) {
	v, ok := q.v[name]
	if !ok {
		return def, nil
	}
	if !slices.Contains(values, v) {
		return "", invalid(name, "the value must be one of "+strings.Join(values, ", "))
	}
	return v, nil
}

// Int returns the parameter as an integer from lo to hi, or def when it is not there. A value outside gets
// invalid-request, never a value that is cut to the range.
func (q Query) Int(name string, lo, hi, def int64) (int64, error) {
	v, ok := q.v[name]
	if !ok {
		return def, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < lo || n > hi || strconv.FormatInt(n, 10) != v {
		return 0, invalid(name, "the value must be a whole number from "+strconv.FormatInt(lo, 10)+" to "+
			strconv.FormatInt(hi, 10))
	}
	return n, nil
}

// Bool returns the parameter as true or false, and whether it is there.
func (q Query) Bool(name string) (value, set bool, err error) {
	v, ok := q.v[name]
	switch {
	case !ok:
		return false, false, nil
	case v == "true":
		return true, true, nil
	case v == "false":
		return false, true, nil
	}
	return false, false, invalid(name, "the value must be true or false")
}

// Time returns the parameter as an RFC 3339 time in UTC with Z, or the zero time when it is not there.
func (q Query) Time(name string) (time.Time, error) {
	v, ok := q.v[name]
	if !ok {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil || !strings.HasSuffix(v, "Z") {
		return time.Time{}, invalid(name, "the value must be a time in RFC 3339 in UTC with Z, such as "+
			"2026-12-18T14:05:00Z")
	}
	return t.UTC(), nil
}

// PageRequest is the page that a list operation reads.
type PageRequest struct {
	Limit int
	// After is the position of the last item of the page before; zero for the first page.
	After cursorPos
	// binding ties a cursor to the filters and the sort it was made for.
	binding [8]byte
}

type cursorPos struct {
	set     bool
	key, id string
}

// Page reads limit and cursor. limit is 1 to hi, at most MaxPageSize, and 100 by default or hi when that is
// smaller. binding is the canonical text of every filter and the sort of the request: a cursor made for another
// binding gets invalid-request.
func (q Query) Page(hi int, binding string) (PageRequest, error) {
	n, err := q.Int("limit", 1, int64(hi), min(DefaultPageSize, int64(hi)))
	if err != nil {
		return PageRequest{}, err
	}
	// Int checked the range already; the explicit bound keeps the conversion safe on 32-bit platforms.
	p := PageRequest{Limit: MaxPageSize}
	if n < MaxPageSize {
		p.Limit = int(n)
	}
	sum := sha256.Sum256([]byte(binding))
	copy(p.binding[:], sum[:])
	raw, ok := q.v["cursor"]
	if !ok {
		return p, nil
	}
	pos, err := decodeCursor(raw, p.binding)
	if err != nil {
		return PageRequest{}, err
	}
	p.After = pos
	return p, nil
}

// encodeCursor returns the opaque cursor of the item with sort key and id: a version byte, the binding, and the
// two texts with their lengths, in unpadded base64url.
func encodeCursor(binding [8]byte, key, id string) string {
	buf := []byte{cursorVersion}
	buf = append(buf, binding[:]...)
	buf = binary.AppendUvarint(buf, uint64(len(key)))
	buf = append(buf, key...)
	buf = binary.AppendUvarint(buf, uint64(len(id)))
	buf = append(buf, id...)
	return base64.RawURLEncoding.EncodeToString(buf)
}

var errCursor = invalid("cursor", "the cursor is not a next_cursor of this list with these filters and this "+
	"sort; start again without a cursor")

// decodeCursor reads a cursor that encodeCursor made with the same binding.
func decodeCursor(s string, binding [8]byte) (cursorPos, error) {
	if s == "" || len(s) > maxCursor {
		return cursorPos{}, errCursor
	}
	buf, err := base64.RawURLEncoding.DecodeString(s)
	// The decoder skips line breaks and unused bits; a cursor must be the one encodeCursor writes, so one position
	// has one cursor.
	if err != nil || base64.RawURLEncoding.EncodeToString(buf) != s || len(buf) < 1+len(binding) ||
		buf[0] != cursorVersion || [8]byte(buf[1:9]) != binding {
		return cursorPos{}, errCursor
	}
	rest := buf[9:]
	key, rest, ok := cursorPart(rest)
	if !ok {
		return cursorPos{}, errCursor
	}
	id, rest, ok := cursorPart(rest)
	if !ok || len(rest) != 0 || id == "" {
		return cursorPos{}, errCursor
	}
	return cursorPos{set: true, key: key, id: id}, nil
}

// cursorPart reads one length-prefixed text of a cursor. A cursor is not signed: it is a position in a list,
// bound to the filters and the sort by its binding, which a client can forge like any query value
// (docs/concepts/08-api.md, "Lists"). So its texts get the same check as a query value.
func cursorPart(b []byte) (string, []byte, bool) {
	n, used := binary.Uvarint(b)
	if used <= 0 || n > maxCursorPart || uint64(len(b)-used) < n {
		return "", nil, false
	}
	s := string(b[used : used+int(n)])
	if !isText(s) {
		return "", nil, false
	}
	return s, b[used+int(n):], true
}

// Page is one page of a list, and the cursor of the next page; Next is empty on the last page.
type Page[T any] struct {
	Items []T
	Next  string
}

// sortable is an item of a list with its sort key and its id, both as texts that compare in the order of the list.
type sortable[T any] struct {
	key, id string
	item    T
}

// errSortKey is the error of a page whose last entry has a sort key or an id longer than a cursor holds. The names
// that internal/auth accepts have at most 64 bytes, well under maxCursorPart; only a row written outside it can be
// longer, and the page then fails with a clear error instead of a cursor that the next request refuses.
var errSortKey = errors.New("a sort key is longer than a cursor holds")

// pageOf sorts all by key, then by id, descending when desc, and returns the page after p.After. It fails with
// errSortKey when the cursor of the next page cannot hold the key or the id of the last entry.
func pageOf[T any](all []sortable[T], desc bool, p PageRequest) (Page[T], error) {
	cmp := func(a, b sortable[T]) int {
		c := strings.Compare(a.key, b.key)
		if c == 0 {
			c = strings.Compare(a.id, b.id)
		}
		if desc {
			return -c
		}
		return c
	}
	slices.SortFunc(all, cmp)
	start := 0
	if p.After.set {
		after := sortable[T]{key: p.After.key, id: p.After.id}
		start = len(all)
		for i, s := range all {
			if cmp(s, after) > 0 {
				start = i
				break
			}
		}
	}
	end := min(len(all), start+p.Limit)
	out := Page[T]{Items: make([]T, 0, end-start)}
	for _, s := range all[start:end] {
		out.Items = append(out.Items, s.item)
	}
	if end < len(all) && end > start {
		last := all[end-1]
		if len(last.key) > maxCursorPart || len(last.id) > maxCursorPart {
			return Page[T]{}, errSortKey
		}
		out.Next = encodeCursor(p.binding, last.key, last.id)
	}
	return out, nil
}

// listPage is pageOf for an operation: errSortKey becomes an internal problem with a fixed log line.
func listPage[T any](a *API, all []sortable[T], desc bool, p PageRequest) (Page[T], error) {
	out, err := pageOf(all, desc, p)
	if err != nil {
		a.logger.Error("an API list cannot make the cursor of its next page", "cause", "sort key too long")
		return Page[T]{}, NewProblem(ProblemInternal, "an entry of this list has a name longer than a cursor holds; "+
			"sort by another field")
	}
	return out, nil
}

// sortKeyInt returns n as a text that sorts like the number: 20 digits, zero-padded. n is never negative.
func sortKeyInt(n int64) string {
	s := strconv.FormatInt(max(n, 0), 10)
	return strings.Repeat("0", 20-len(s)) + s
}

// sortKeyTime returns t as a text that sorts like the time: the microseconds since 1970, zero-padded.
func sortKeyTime(t time.Time) string { return sortKeyInt(t.UnixMicro()) }

// sortKeyText cuts a name to what a cursor holds, at the start of a character. Names that share the cut start are
// then ordered by id, so the order stays total.
func sortKeyText(s string) string {
	if len(s) <= maxCursorPart {
		return s
	}
	s = s[:maxCursorPart]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

var mirrorNamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// etagPattern is the IfMatch parameter of api/openapi.yaml: one strong entity tag, never "*".
var etagPattern = regexp.MustCompile(`^"[!#-~]{1,64}"$`)

// ifMatch reads the If-Match header of a change (docs/concepts/08-api.md, "Changes").
func ifMatch(values []string) (string, error) {
	if len(values) == 0 {
		return "", NewProblem(ProblemPreconditionRequired, "this change needs If-Match with the ETag of the "+
			"object; read the object with GET and send its ETag")
	}
	if len(values) != 1 || !etagPattern.MatchString(values[0]) {
		return "", invalid("If-Match", "If-Match takes the one ETag that GET returned, in double quotes; "+
			"* is refused")
	}
	return values[0], nil
}
