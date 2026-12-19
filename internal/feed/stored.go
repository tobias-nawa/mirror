// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"encoding/json"
	"fmt"

	"github.com/tobias-nawa/mirror/internal/store"
)

// storedEntry is the part of an Entry that the database keeps in the data column of feed_entries.
type storedEntry struct {
	Versions []string `json:"versions,omitempty"`
	Ranges   []Range  `json:"ranges,omitempty"`
	// Failed is set when the affected element did not parse (Entry.Err).
	Failed bool `json:"failed,omitempty"`
}

// encodeEntry returns the stored form of e. The versions and ranges came out of ParseRecord, so they encode.
func encodeEntry(e Entry) []byte {
	data, _ := json.Marshal(storedEntry{Versions: e.Versions, Ranges: e.Ranges, Failed: e.Err != nil})
	return data
}

// decodeEntry builds the Entry of typ from a stored match. Data that does not decode is an error, which blocks the
// version with feed-unavailable.
func decodeEntry(typ string, m store.FeedMatch) (Entry, error) {
	var s storedEntry
	if err := json.Unmarshal(m.Data, &s); err != nil {
		return Entry{}, fmt.Errorf("feed: the stored entry of record %s does not decode: %w", m.ID, err)
	}
	e := Entry{ID: m.ID, Type: typ, Versions: s.Versions, Ranges: s.Ranges}
	if s.Failed {
		e.Err = fmt.Errorf("feed: record %s has an affected element that did not parse", m.ID)
	}
	return e, nil
}
