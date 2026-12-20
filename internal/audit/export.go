// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package audit

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/tobias-nawa/mirror/internal/store"
)

// ErrExportTooLarge means more entries match the filter of an export than ExportLimit. Export writes nothing.
var ErrExportTooLarge = errors.New("the export is too large")

// ExportLimit is the most entries of one export. A line has at most about 25 KiB (MaxDetails and the other field
// limits), so an export stays below about 25 GB; an operator exports a longer time in parts.
const ExportLimit = 1_000_000

// exportLimit is ExportLimit; the tests lower it.
var exportLimit = ExportLimit

// Head is the newest entry of a node when an export was written. Verify with the heads of an earlier export finds
// entries that were removed from the end of a chain, which the chain itself cannot show (decision 0027). Its JSON
// form is the last lines of an export: {"record":"head","node":...,"seq":...,"sha256":...}.
type Head struct {
	Node string
	Seq  int64
	Hash [32]byte
}

type headLine struct {
	Record string `json:"record"`
	Node   string `json:"node"`
	Seq    int64  `json:"seq"`
	Hash   string `json:"sha256"`
}

// MarshalJSON returns the line of the export.
func (h Head) MarshalJSON() ([]byte, error) {
	return json.Marshal(headLine{Record: "head", Node: h.Node, Seq: h.Seq, Hash: hex.EncodeToString(h.Hash[:])})
}

// UnmarshalJSON reads a head line of an export. An operator brings the export back from elsewhere, so every field
// is checked.
func (h *Head) UnmarshalJSON(b []byte) error {
	var l headLine
	if err := json.Unmarshal(b, &l); err != nil {
		return fmt.Errorf("read a head of the audit log: %w", err)
	}
	if l.Record != "head" {
		return fmt.Errorf("read a head of the audit log: the line is a record %q", l.Record)
	}
	if err := checkNode(l.Node); err != nil {
		return fmt.Errorf("read a head of the audit log: %w", err)
	}
	if l.Seq < 1 {
		return fmt.Errorf("read a head of the audit log: sequence %d; it starts at 1", l.Seq)
	}
	sum, err := hex.DecodeString(l.Hash)
	if err != nil || len(sum) != len(h.Hash) || hex.EncodeToString(sum) != l.Hash {
		return errors.New("read a head of the audit log: sha256 is not 64 lower-case hex digits")
	}
	*h = Head{Node: l.Node, Seq: l.Seq}
	copy(h.Hash[:], sum)
	return nil
}

// Export writes the entries that f selects to w as JSON Lines, the oldest first: one Entry in its JSON form per
// line, and then the Head of every node, whatever f selects. It ends at the newest entry that existed when it
// started, and it writes nothing when more than ExportLimit entries match. It reads in pages, so that writes go on
// during a long export. It returns the number of entries written.
func (l *Log) Export(ctx context.Context, f Filter, w io.Writer) (int, error) {
	sf, err := f.toStore()
	if err != nil {
		return 0, err
	}
	upTo, err := l.st.LastAuditID(ctx)
	if err != nil {
		return 0, err
	}
	n, err := l.st.CountAudit(ctx, sf, upTo, exportLimit+1)
	if err != nil {
		return 0, err
	}
	if n > exportLimit {
		return 0, fmt.Errorf("%w: more than %d entries match; export a shorter time range", ErrExportTooLarge,
			exportLimit)
	}
	heads, err := l.st.AuditHeads(ctx, upTo)
	if err != nil {
		return 0, err
	}
	enc := json.NewEncoder(w)
	written := 0
	for after := int64(0); upTo > 0; {
		rows, err := l.st.AuditEntries(ctx, sf, store.AuditPage{After: after, UpTo: upTo, Oldest: true,
			Limit: store.MaxAuditPage})
		if err != nil {
			return written, err
		}
		for _, r := range rows {
			if err := enc.Encode(fromStore(r)); err != nil {
				return written, fmt.Errorf("write the export of the audit log: %w", err)
			}
			written++
		}
		if len(rows) < store.MaxAuditPage {
			break
		}
		after = rows[len(rows)-1].ID
	}
	for _, h := range heads {
		if err := enc.Encode(Head{Node: h.Node, Seq: h.Seq, Hash: h.Sum}); err != nil {
			return written, fmt.Errorf("write the export of the audit log: %w", err)
		}
	}
	return written, nil
}
