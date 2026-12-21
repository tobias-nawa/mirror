// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package release

import (
	"fmt"
	"math"
	"time"
)

// Limits of the timestamp (docs/concepts/15-updates.md, The release timestamp).
const (
	MaxTimestamp = 4 << 10
	maxValidity  = 7 * 24 * time.Hour
)

// Timestamp is a parsed release timestamp: which manifest is the newest, and until when.
type Timestamp struct {
	Sequence uint64
	Manifest [32]byte
	Issued   time.Time
	Expires  time.Time
}

// parseTimestamp reads a release timestamp by every rule of the format.
func parseTimestamp(data []byte) (Timestamp, error) {
	lines, err := splitLines(data, MaxTimestamp)
	if err != nil {
		return Timestamp{}, fmt.Errorf("release timestamp: %w", err)
	}
	p := &parser{lines: lines}
	p.header("mirror-release-timestamp")
	var t Timestamp
	t.Sequence = p.number("sequence", 1, math.MaxInt64)
	t.Manifest = p.hash("manifest", p.value("manifest"))
	t.Issued = p.date("issued")
	t.Expires = p.date("expires")
	if p.err == nil && (!t.Expires.After(t.Issued) || t.Expires.Sub(t.Issued) > maxValidity) {
		p.n--
		p.fail("expires must be after issued and at most 7 days later")
	}
	if err := p.end(); err != nil {
		return Timestamp{}, fmt.Errorf("release timestamp: %w", err)
	}
	return t, nil
}
