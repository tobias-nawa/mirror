// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"time"
)

// Limits of a modified_id.csv list. The npm list of the OSV export, the longest, had 234,583 lines of at most 50
// bytes on 2026-12-18. maxListLines is a variable so that a test can reach it without millions of lines.
const maxListLineLen = 256

var maxListLines = 1 << 21

var errLongLine = fmt.Errorf("feed: modified list has a line longer than %d bytes", maxListLineLen)

// ModifiedID is one line of a modified_id.csv list: the id of a record and the time it was last changed.
type ModifiedID struct {
	Modified time.Time
	ID       string
}

// ReadModifiedIDs reads the modified_id.csv list of one ecosystem directory of the OSV export
// (https://google.github.io/osv.dev/data/#downloading-recent-changes). Each line is "<time>,<id>": a time in
// RFC 3339 in UTC and an id in the character set of the schema. The list of the whole export, whose lines carry the
// ecosystem directory before the id, is not accepted: the slash is outside the id character set.
//
// The export sorts the list newest first. ReadModifiedIDs returns the lines whose time is at or after since and stops
// at the first older line. It returns an error for a line that is newer than the line before it: past such a line,
// stopping early could skip a changed record. An equal time is kept, because two records can change in the same
// second, and reading one twice does no harm. The list has at least one and at most 2,097,152 lines of at most 256
// bytes, and no empty line; the last line may end in a line break.
func ReadModifiedIDs(r io.Reader, since time.Time) ([]ModifiedID, error) {
	sc := bufio.NewScanner(r)
	// The scanner takes the larger of the capacity and the maximum as its limit. The buffer has room for the line
	// end, "\n" or "\r\n", which the scanner has to see; the length check below counts the line without it.
	sc.Buffer(make([]byte, 0, maxListLineLen+2), maxListLineLen+2)
	var out []ModifiedID
	var prev time.Time
	n := 0
	for sc.Scan() {
		n++
		if n > maxListLines {
			return nil, fmt.Errorf("feed: modified list has more than %d lines", maxListLines)
		}
		if len(sc.Bytes()) > maxListLineLen {
			return nil, errLongLine
		}
		m, err := parseModifiedLine(sc.Bytes())
		if err != nil {
			return nil, fmt.Errorf("feed: modified list line %d: %w", n, err)
		}
		if n > 1 && m.Modified.After(prev) {
			return nil, fmt.Errorf("feed: modified list line %d is newer than the line before it", n)
		}
		prev = m.Modified
		if m.Modified.Before(since) {
			return out, nil
		}
		out = append(out, m)
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, errLongLine
		}
		return nil, fmt.Errorf("feed: cannot read the modified list: %w", err)
	}
	if n == 0 {
		return nil, errors.New("feed: modified list is empty")
	}
	return out, nil
}

// parseModifiedLine reads one line. bufio.ScanLines drops a final "\r", so a line that ends in "\r\n" is accepted
// as the same line; any other "\r" fails the id check.
func parseModifiedLine(line []byte) (ModifiedID, error) {
	ts, id, ok := bytes.Cut(line, []byte(","))
	if !ok {
		return ModifiedID{}, errors.New("has no comma")
	}
	t, err := parseTime(string(ts))
	if err != nil {
		return ModifiedID{}, fmt.Errorf("time %w", err)
	}
	if err := checkID(string(id)); err != nil {
		return ModifiedID{}, fmt.Errorf("id %w", err)
	}
	return ModifiedID{Modified: t, ID: string(id)}, nil
}
