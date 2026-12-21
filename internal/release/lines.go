// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package release

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// timeLayout is the one form of a date in the signed files: UTC to the second, so the install scripts compare two
// dates as text.
const timeLayout = "2006-01-02T15:04:05Z"

// splitLines checks the text rules of a signed file and returns its lines: at most limit bytes, printable ASCII,
// LF after every line, no empty line, single spaces between fields and none at an end.
func splitLines(data []byte, limit int) ([]string, error) {
	if len(data) > limit {
		return nil, fmt.Errorf("the file has more than %d bytes", limit)
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return nil, errors.New("the file does not end with a line end")
	}
	for i, c := range data {
		if c != '\n' && (c < 0x20 || c > 0x7e) {
			return nil, fmt.Errorf("byte %d is not printable ASCII", i+1)
		}
	}
	lines := strings.Split(string(data[:len(data)-1]), "\n")
	for i, l := range lines {
		if l == "" || strings.HasPrefix(l, " ") || strings.HasSuffix(l, " ") || strings.Contains(l, "  ") {
			return nil, fmt.Errorf("line %d is empty or has a space too many", i+1)
		}
	}
	return lines, nil
}

// parser reads the lines of a signed file in their fixed order. The first error stops it.
type parser struct {
	lines []string
	n     int
	err   error
}

func (p *parser) fail(format string, args ...any) {
	if p.err == nil {
		p.err = fmt.Errorf("line %d: "+format, append([]any{p.n + 1}, args...)...)
	}
}

// next reports whether the next line has the key.
func (p *parser) next(key string) bool {
	return p.err == nil && p.n < len(p.lines) && strings.HasPrefix(p.lines[p.n], key+" ")
}

// fields returns the values of the line with the key, which must have exactly count values.
func (p *parser) fields(key string, count int) []string {
	if p.err != nil {
		return make([]string, count)
	}
	if !p.next(key) {
		p.fail("want the line %q", key)
		return make([]string, count)
	}
	f := strings.Split(p.lines[p.n], " ")[1:]
	if len(f) != count {
		p.fail("%q has %d values, not %d", key, len(f), count)
		return make([]string, count)
	}
	p.n++
	return f
}

func (p *parser) value(key string) string { return p.fields(key, 1)[0] }

// header reads the first line: the name of the format and its version 1.
func (p *parser) header(name string) {
	if v := p.value(name); p.err == nil && v != "1" {
		p.fail("format version %q is not 1", printable(v))
	}
}

// number reads a whole number from lo to hi, in decimal without sign or leading zero.
func (p *parser) number(key string, lo, hi uint64) uint64 {
	return p.parseNumber(key, p.value(key), lo, hi)
}

func (p *parser) parseNumber(key, v string, lo, hi uint64) uint64 {
	if p.err != nil {
		return 0
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil || v != strconv.FormatUint(n, 10) || n < lo || n > hi {
		p.fail("%s %q is not a number from %d to %d", key, printable(v), lo, hi)
		return 0
	}
	return n
}

// date reads a date in timeLayout.
func (p *parser) date(key string) time.Time {
	v := p.value(key)
	if p.err != nil {
		return time.Time{}
	}
	t, err := time.Parse(timeLayout, v)
	if err != nil || t.Format(timeLayout) != v {
		p.fail("%s %q is not a date of the form %s", key, printable(v), timeLayout)
	}
	return t
}

// hash reads a SHA-256 in lowercase hex.
func (p *parser) hash(key, v string) [32]byte {
	var h [32]byte
	if p.err != nil {
		return h
	}
	b, err := hex.DecodeString(v)
	if err != nil || len(b) != len(h) || v != hex.EncodeToString(b) {
		p.fail("%s %q is not a SHA-256 in lowercase hex", key, printable(v))
		return h
	}
	copy(h[:], b)
	return h
}

// end fails when a line is left.
func (p *parser) end() error {
	if p.err == nil && p.n < len(p.lines) {
		p.fail("unexpected line %q", printable(strings.SplitN(p.lines[p.n], " ", 2)[0]))
	}
	return p.err
}
