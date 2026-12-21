// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package cache

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/store"
)

// ReasonRequest is the reason of an eviction that a person asked for (evictBlob, mirror cache evict).
const ReasonRequest = "request"

// The refusals of an eviction on request.
var (
	// ErrNoBlob means no blob of the request is in the cache of this node.
	ErrNoBlob = errors.New("the blob is not in the cache of this node")
	// ErrPinned means a pin covers a use that the request would end; the error names the mirrors.
	ErrPinned = errors.New("a pin covers the blob")
	// ErrNoMirror means the settings in force have no mirror of the name.
	ErrNoMirror = errors.New("no mirror of the config has this name")
	// ErrBusy means a blob of the request is being sent; nothing changed, and the request can be sent again. The
	// function of a Change gets it, so it can turn it into an answer of its own.
	ErrBusy = errors.New("the blob is being sent")
)

// Request is an eviction that a person asked for.
type Request struct {
	// Mirror ends only the uses of this mirror; "" ends every use.
	Mirror string
	// Sums are the sha256 of the blobs, in hex.
	Sums []string
	// Change runs fn in one transaction, which writes the entries of the request (service.API.Change).
	Change func(fn func(*store.Agreed) error) error
	// Entry appends the audit log entry of one eviction as the person who asked, in the transaction of Change.
	Entry func(tx *store.Agreed, ev audit.Event) error
}

// Evict ends the uses that r names and removes each blob that no use is left of, with an audit log entry for each
// ended use, in one transaction. A pin refuses the whole request, as a pin also keeps a blob from a cleanup run;
// a mirror in keep does not, as the person asks for exactly this. It runs while no cleanup run and no flush of
// serves runs.
func (e *Evictor) Evict(ctx context.Context, r Request) ([]Eviction, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.o.Uses.writing.Lock()
	defer e.o.Uses.writing.Unlock()
	ends, err := e.requested(ctx, r)
	if err != nil {
		return nil, err
	}
	var removed []string
	err = r.Change(func(tx *store.Agreed) error {
		removed = removed[:0]
		c := tx.AuditLog().Cache()
		for _, ev := range ends {
			if err := endRequested(ctx, c, ev); err != nil {
				return err
			}
		}
		for _, sum := range uniqueSums(ends) {
			dropped, err := c.DropBlob(ctx, sum)
			if err != nil {
				return err
			}
			if dropped {
				removed = append(removed, sum)
			}
		}
		for _, ev := range ends {
			if err := r.Entry(tx, evictEvent(e.o.Now(), audit.Actor{}, audit.NoPort, ev,
				slices.Contains(removed, ev.SHA256))); err != nil {
				return err
			}
		}
		for _, sum := range removed {
			if err := e.removeFile(sum); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, sum := range removed {
		e.o.Uses.forget(sum)
	}
	return ends, nil
}

// endRequested ends the use of one eviction, or every use of its blob when it names no mirror.
func endRequested(ctx context.Context, c *store.CacheWriter, ev Eviction) error {
	if ev.Mirror == "" {
		return c.EndUses(ctx, ev.SHA256)
	}
	_, err := c.EndUse(ctx, ev.Mirror, ev.SHA256)
	return err
}

// requested reads the uses that r ends: one eviction per use, and one without a mirror for a blob that no mirror
// uses. A use that a pin covers refuses the request.
func (e *Evictor) requested(ctx context.Context, r Request) ([]Eviction, error) {
	if len(r.Sums) == 0 {
		return nil, ErrNoBlob
	}
	uses, err := e.o.Store.UsesOfBlobs(ctx, r.Sums...)
	if err != nil {
		return nil, err
	}
	pins, err := FilePins(ctx, e.o.Store, e.o.Settings())
	if err != nil {
		return nil, err
	}
	var ends []Eviction
	var pinned []string
	for _, u := range uses {
		if r.Mirror != "" && u.Mirror != r.Mirror {
			continue
		}
		if u.Pinned || pins[u.Mirror][u.SHA256] {
			pinned = append(pinned, u.Mirror)
			continue
		}
		ends = append(ends, Eviction{Mirror: u.Mirror, SHA256: u.SHA256, Size: u.Size, Reason: ReasonRequest})
	}
	if len(pinned) > 0 {
		slices.Sort(pinned)
		return nil, fmt.Errorf("%w on the mirror %s", ErrPinned, strings.Join(slices.Compact(pinned), ", "))
	}
	if r.Mirror == "" {
		unused, err := e.unusedOf(ctx, r.Sums)
		if err != nil {
			return nil, err
		}
		ends = append(ends, unused...)
	}
	if len(ends) == 0 {
		return nil, ErrNoBlob
	}
	return ends, nil
}

// unusedOf returns an eviction for each blob of sums that is present and that no mirror uses.
func (e *Evictor) unusedOf(ctx context.Context, sums []string) ([]Eviction, error) {
	unused, err := e.o.Store.UnusedBlobs(ctx)
	if err != nil {
		return nil, err
	}
	var out []Eviction
	for _, b := range unused {
		if slices.Contains(sums, b.SHA256) {
			out = append(out, Eviction{SHA256: b.SHA256, Size: b.Size, Reason: ReasonRequest})
		}
	}
	return out, nil
}

// uniqueSums returns the sha256 of the evictions, each once, in order.
func uniqueSums(ends []Eviction) []string {
	var out []string
	for _, ev := range ends {
		if !slices.Contains(out, ev.SHA256) {
			out = append(out, ev.SHA256)
		}
	}
	return out
}

// EvictPackage evicts the blobs of the package pkg, or of its version when version is not "", that r.Mirror uses:
// the files with a hash record of the package type of the mirror (`mirror cache evict`). It returns the uses that
// ended and the bytes of their blobs.
func (e *Evictor) EvictPackage(ctx context.Context, pkg, version string, r Request) (int, int64, error) {
	m := e.o.Settings().Mirrors[r.Mirror]
	if m == nil {
		return 0, 0, ErrNoMirror
	}
	sums, err := e.o.Store.BlobsOfPackage(ctx, m.Type, pkg, version)
	if err != nil {
		return 0, 0, err
	}
	r.Sums = sums
	ends, err := e.Evict(ctx, r)
	var n int64
	for _, ev := range ends {
		n += ev.Size
	}
	return len(ends), n, err
}

// Refusal is the text for a person of an error of Evict or EvictPackage that refuses the request, and "" for any
// other error. It quotes no value of the request but the names of mirrors with pins, which the config names.
func Refusal(err error) string {
	switch {
	case errors.Is(err, ErrNoMirror):
		return ErrNoMirror.Error()
	case errors.Is(err, ErrNoBlob):
		return "the cache of this node holds no file of it; nothing changed"
	case errors.Is(err, ErrPinned):
		return err.Error() + "; remove the pin first"
	case errors.Is(err, ErrBusy):
		return "a file of it is being sent, and nothing changed; run the command again"
	}
	return ""
}
