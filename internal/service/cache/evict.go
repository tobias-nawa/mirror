// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package cache

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/store"
)

// CleanupInterval is how often a cleanup run starts (docs/concepts/09-storage-and-cache.md, "Terms added here").
const CleanupInterval = time.Hour

// Blobs is the storage folder that a cleanup run reads and removes from: blob.Store.
type Blobs interface {
	Remove(d blob.Digest) error
	Volume() (blob.Volume, error)
}

// EvictorOptions are what an Evictor reads and writes.
type EvictorOptions struct {
	Store *store.Store
	Blobs Blobs
	Log   *audit.Log
	Uses  *Uses
	// Settings returns the settings in force.
	Settings func() *config.Settings
	Now      func() time.Time
}

// Evictor runs the cleanup runs of this node, one at a time.
type Evictor struct {
	o  EvictorOptions
	mu sync.Mutex

	roomMu sync.Mutex
	// noRoom holds per mirror the last store that a cleanup run could not make room for.
	noRoom map[string]noRoom
}

// NewEvictor returns an Evictor.
func NewEvictor(o EvictorOptions) *Evictor { return &Evictor{o: o, noRoom: map[string]noRoom{}} }

// Result is what one cleanup run did.
type Result struct {
	// Bytes are the bytes of the files removed, by the reason of the eviction that removed them.
	//
	// TODO(#282): add them to mirror_cache_evicted_bytes once the node has a metrics port.
	Bytes map[string]int64
	// Removed counts the files removed, Ended the uses ended, Held the blobs left because a File of them was open,
	// and Pinned the blobs left because a pin was added after the run read the uses; the next run tries the held
	// ones again.
	Removed, Ended, Held, Pinned int
}

// Run is one cleanup run: it writes the serves that wait, reads the uses and the limits in force, and evicts by
// MakePlan. Each blob is evicted in a transaction of its own with its audit log entries, and its file is removed
// last in that transaction, so a file that cannot be removed leaves the database as it was.
//
// TODO(#240): count an encrypted blob by its size on disk, once blob.File has DiskSize.
func (e *Evictor) Run(ctx context.Context) (Result, error) { return e.run(ctx, need{}) }

// run is Run that also makes room for a blob that is about to be stored.
func (e *Evictor) run(ctx context.Context, n need) (Result, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.o.Uses.writing.Lock()
	defer e.o.Uses.writing.Unlock()
	res := Result{Bytes: map[string]int64{}}
	if _, err := e.o.Uses.flush(ctx); err != nil {
		return res, err
	}
	plan, l, err := e.plan(ctx, n)
	if err != nil {
		return res, err
	}
	if n.Bytes > 0 && !plan.reaches(l, n.Mirror) {
		return res, errNoRoom
	}
	bySum := map[string][]Eviction{}
	for _, ev := range plan.Ends {
		bySum[ev.SHA256] = append(bySum[ev.SHA256], ev)
	}
	var errs []error
	for _, sum := range slices.Sorted(maps.Keys(bySum)) {
		errs = append(errs, e.apply(ctx, sum, bySum[sum], plan.Drop[sum], &res))
	}
	return res, errors.Join(errs...)
}

// plan reads the uses, the volume, and the limits, and makes the plan of the run. It returns the limits the plan
// was made for, which leave the room n needs.
func (e *Evictor) plan(ctx context.Context, n need) (Plan, Limits, error) {
	s := e.o.Settings()
	vol, err := e.o.Blobs.Volume()
	if err != nil {
		return Plan{}, Limits{}, fmt.Errorf("read the free disk of the storage folder: %w", err)
	}
	uses, err := e.o.Store.UsesOfBlobs(ctx)
	if err != nil {
		return Plan{}, Limits{}, err
	}
	unused, err := e.o.Store.UnusedBlobs(ctx)
	if err != nil {
		return Plan{}, Limits{}, err
	}
	pinned, err := FilePins(ctx, e.o.Store, s)
	if err != nil {
		return Plan{}, Limits{}, err
	}
	l := LimitsOf(s)
	l.Free, l.Pinned, l.Now, l.MinFree = vol.Free, pinned, e.o.Now(), minFree(s, vol)
	l.reserve(n)
	return MakePlan(uses, unused, l), l, nil
}

// LimitsOf returns the limits of s, without the volume, the file pins, and the time.
func LimitsOf(s *config.Settings) Limits {
	l := Limits{Mirrors: map[string]MirrorLimits{}, MaxSize: math.MaxInt64}
	if s.Cache.MaxSize != nil {
		l.MaxSize = int64(*s.Cache.MaxSize)
	}
	for name, m := range s.Mirrors {
		ml := MirrorLimits{Mode: s.Cache.Mode}
		if m.Cache.Mode != "" {
			ml.Mode = m.Cache.Mode
		}
		if m.Cache.MaxSize != nil {
			ml.MaxSize = int64(*m.Cache.MaxSize)
		}
		if d := firstSet(m.Cache.MaxUnused, s.Cache.MaxUnused); d != nil {
			ml.MaxUnused = *d
		}
		l.Mirrors[name] = ml
	}
	return l
}

// firstSet returns the first value that is set.
func firstSet[T any](values ...*T) *T {
	for _, v := range values {
		if v != nil {
			return v
		}
	}
	return nil
}

// FilePins returns the blobs of each mirror that a pin of the config file names: the files of the package, or of
// its version, that have a hash record. The pins of the database are read with the uses.
func FilePins(ctx context.Context, st *store.Store, s *config.Settings) (map[string]map[string]bool, error) {
	out := map[string]map[string]bool{}
	for _, p := range s.Pins {
		m := s.Mirrors[p.Mirror]
		if m == nil {
			continue
		}
		sums, err := st.BlobsOfPackage(ctx, m.Type, p.Package, p.Version)
		if err != nil {
			return nil, err
		}
		if out[p.Mirror] == nil {
			out[p.Mirror] = map[string]bool{}
		}
		for _, sum := range sums {
			out[p.Mirror][sum] = true
		}
	}
	return out, nil
}

// errHeld rolls back the eviction of a blob that a File holds.
var errHeld = ErrBusy

// apply ends the uses of one blob and, when drop is set and no use is left, removes its row and its file, with an
// audit log entry for each eviction, in one transaction.
func (e *Evictor) apply(ctx context.Context, sum string, ends []Eviction, drop bool, res *Result) error {
	removed := false
	err := e.o.Store.WriteAudit(ctx, func(w *store.AuditWriter) error {
		removed = false
		c := w.Cache()
		for _, ev := range ends {
			if ev.Mirror == "" {
				continue
			}
			if err := checkPin(ctx, c, ev); err != nil {
				return err
			}
			if _, err := c.EndUse(ctx, ev.Mirror, sum); err != nil {
				return err
			}
		}
		if drop {
			var err error
			if removed, err = c.DropBlob(ctx, sum); err != nil {
				return err
			}
		}
		for _, ev := range ends {
			if _, err := e.o.Log.Append(ctx, w, evictEvent(e.o.Now(), audit.System, audit.NoPort, ev, removed)); err != nil {
				return err
			}
		}
		if removed {
			return e.removeFile(sum)
		}
		return nil
	})
	switch {
	case errors.Is(err, errHeld):
		res.Held++
		return nil
	case errors.Is(err, ErrPinned):
		res.Pinned++
		return nil
	case err != nil:
		return fmt.Errorf("evict the blob %s: %w", sum, err)
	}
	res.Ended += len(ends)
	e.o.Uses.forgetEnds(ends)
	if removed {
		e.o.Uses.forget(sum)
		res.Removed++
		// The last eviction of the blob ended its last use, so its reason removed the file.
		last := ends[len(ends)-1]
		res.Bytes[last.Reason] += last.Size
	}
	return nil
}

// checkPin refuses with ErrPinned the eviction ev when a pin of the database covers its use, read in the
// transaction that ends it: a pin may be added after the plan read the uses, and no lock of the Evictor keeps it
// out. The end of a use of a removed mirror, of a mirror in off, or of a blob without a use is no limit, which a
// pin does not hold back.
func checkPin(ctx context.Context, c *store.CacheWriter, ev Eviction) error {
	switch ev.Reason {
	case ReasonMirrorOff, ReasonMirrorRemoved, ReasonNoUse:
		return nil
	}
	pinned, err := c.Pinned(ctx, ev.Mirror, ev.SHA256)
	switch {
	case err != nil:
		return err
	case pinned:
		return ErrPinned
	}
	return nil
}

// removeFile deletes the file of the blob sum; a missing file is no fault, as its row is gone with it.
func (e *Evictor) removeFile(sum string) error {
	d, err := blob.ParseDigest(sum)
	if err != nil {
		return err
	}
	err = e.o.Blobs.Remove(d)
	switch {
	case errors.Is(err, blob.ErrInUse):
		return errHeld
	case err == nil, errors.Is(err, fs.ErrNotExist):
		return nil
	}
	return err
}

// evictEvent is the audit log entry of one eviction: the mirror whose use ended, or none for a blob without a use;
// the sha256, the size, and the reason; and whether the file was deleted or another use keeps it.
func evictEvent(at time.Time, actor audit.Actor, port audit.Port, ev Eviction, removed bool) audit.Event {
	file := "kept"
	if removed {
		file = "deleted"
	}
	return audit.Event{Time: at.UTC(), Kind: audit.CacheEvict, Actor: actor, Port: port, Mirror: ev.Mirror,
		Notes: []audit.Note{{Name: "sha256", Value: ev.SHA256}, {Name: "size", Value: strconv.FormatInt(ev.Size, 10)},
			{Name: "reason", Value: ev.Reason}, {Name: "file", Value: file}}}
}

// Loop runs a cleanup run at once and then every interval until ctx ends, so a node that was stopped for a while
// keeps its limits from the start. onErr gets each failed run.
func (e *Evictor) Loop(ctx context.Context, interval time.Duration, onErr func(error)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if _, err := e.Run(ctx); err != nil {
			onErr(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
