// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package audit

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/tobias-nawa/mirror/internal/store"
)

// partReserve is the room in the details of an entry for the note part and the JSON around the changes and notes.
const partReserve = 256

// AppendParts appends e like Append. When its changes do not fit the details of one entry, they go into as many
// entries as needed, each with the notes of e and the note part ("1/3"), in the transaction of w. An event without
// changes is one entry. A single change that does not fit one entry refuses the whole event.
func (l *Log) AppendParts(ctx context.Context, w *store.AuditWriter, e Event) error {
	parts, err := splitChanges(e.Changes, e.Notes)
	if err != nil {
		return fmt.Errorf("write the audit log: event %s: %w", e.Kind, err)
	}
	for i, part := range parts {
		p := e
		p.Changes = part
		if len(parts) > 1 {
			p.Notes = append(append([]Note(nil), e.Notes...),
				Note{Name: "part", Value: fmt.Sprintf("%d/%d", i+1, len(parts))})
		}
		if _, err := l.Append(ctx, w, p); err != nil {
			return err
		}
	}
	return nil
}

// splitChanges puts the changes into parts whose details each fit MaxDetails together with notes.
func splitChanges(changes []Change, notes []Note) ([][]Change, error) {
	b, err := json.Marshal(notes)
	if err != nil {
		return nil, err
	}
	room := MaxDetails - len(b) - partReserve
	parts := [][]Change{nil}
	used := 0
	for _, c := range changes {
		b, err := json.Marshal(c)
		if err != nil {
			return nil, err
		}
		size := len(b) + 1
		if size > room {
			return nil, fmt.Errorf("the change of %s does not fit an entry", c.Key)
		}
		if used+size > room {
			parts = append(parts, nil)
			used = 0
		}
		parts[len(parts)-1] = append(parts[len(parts)-1], c)
		used += size
	}
	return parts, nil
}
