// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package mirrors

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// maxListedIDs bounds the ids of one kind that the entry of a removal lists; the count is always there. 50 ids of
// each of the seven kinds stay well below audit.MaxDetails.
const maxListedIDs = 50

// remove removes the mirror t in tx: what belongs to it alone (store.RemoveMirror), then its settings with the entry
// mirror.remove, which counts and names the removed rows, then an entry token.revoke for each pull token that the
// removal revoked because the mirror was its last (docs/concepts/05-roles-and-auth.md).
func (o *Ops) remove(ctx context.Context, tx *store.Agreed, who service.APICaller, t target) error {
	by := audit.Token(who.TokenID()).String()
	r, err := tx.RemoveMirror(ctx, t.name, by, o.api.Now())
	if err != nil {
		return err
	}
	if err := o.store(ctx, tx, who, change{kind: audit.MirrorRemove, name: t.name, old: t.keys,
		notes: removalNotes(r)}); err != nil {
		return err
	}
	for _, id := range r.RevokedTokens {
		tk, err := tx.Token(ctx, id)
		if err != nil {
			return err
		}
		if err := o.api.AppendAudit(ctx, tx, who, audit.Event{Kind: audit.TokenRevoke,
			Notes: append(tokenNotes(tk), audit.Note{Name: "mirror_removed", Value: t.name})}); err != nil {
			return err
		}
	}
	return nil
}

// removalNotes counts each kind of row that a removal took, and lists the ids of up to maxListedIDs of them.
func removalNotes(r store.MirrorRemoval) []audit.Note {
	var out []audit.Note
	for _, k := range []struct {
		name string
		ids  []int64
	}{
		{"deny_entries", r.DenyEntries}, {"allow_entries", r.AllowEntries}, {"exemptions", r.Exemptions},
		{"closed_requests", r.ClosedRequests}, {"malware_releases", r.MalwareReleases}, {"pins", r.Pins},
	} {
		texts := make([]string, len(k.ids))
		for i, id := range k.ids {
			texts[i] = strconv.FormatInt(id, 10)
		}
		out = append(out, listNote(k.name, texts))
	}
	return append(out, listNote("revoked_tokens", r.RevokedTokens),
		audit.Note{Name: "blob_uses", Value: strconv.FormatInt(r.BlobUses, 10)},
		audit.Note{Name: "token_limits", Value: strconv.FormatInt(r.TokenLimits, 10)})
}

// listNote is the count of ids, then the ids, at most maxListedIDs of them: "2: 7 9".
func listNote(name string, ids []string) audit.Note {
	text := strconv.Itoa(len(ids))
	if len(ids) > 0 {
		text += ": " + strings.Join(ids[:min(len(ids), maxListedIDs)], " ")
	}
	if len(ids) > maxListedIDs {
		text += " ..."
	}
	return audit.Note{Name: name, Value: text}
}

// tokenNotes name a revoked token as an entry of the auth package does: id, name, kind, owner, scopes, mirrors, and
// expiry. The secret is never part of a token row.
func tokenNotes(t store.Token) []audit.Note {
	owner := "machine"
	if t.OwnerID != 0 {
		owner = "user:" + strconv.FormatInt(t.OwnerID, 10)
	}
	notes := []audit.Note{{Name: "id", Value: t.ID}, {Name: "name", Value: t.Name}, {Name: "kind", Value: t.Kind},
		{Name: "owner", Value: owner}, {Name: "scopes", Value: strings.Join(t.Scopes, " ")}}
	if len(t.Mirrors) > 0 {
		notes = append(notes, audit.Note{Name: "mirrors", Value: strings.Join(t.Mirrors, " ")})
	}
	return append(notes, audit.Note{Name: "expires", Value: t.ExpiresAt.UTC().Format(time.RFC3339)})
}
