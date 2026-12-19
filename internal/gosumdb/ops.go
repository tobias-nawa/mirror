// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package gosumdb

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"

	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/tobias-nawa/mirror/internal/store"
)

// ops are the operations of one lookup for the client of x/mod (sumdb.ClientOps). The client calls ReadRemote from
// several goroutines at once, so the flags are atomic. They say why the lookup failed: the error of x/mod is text.
type ops struct {
	db  *DB
	ctx context.Context

	notFound    atomic.Bool
	unreachable atomic.Bool
	misbehavior atomic.Bool
}

var _ sumdb.ClientOps = (*ops)(nil)

// ReadRemote fetches a lookup or a tile. A lookup answer must also carry a valid signature of every other key.
func (o *ops) ReadRemote(path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(o.ctx, http.MethodGet, o.db.url+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := o.db.client.Do(req)
	if err != nil {
		o.unreachable.Store(true)
		return nil, errors.New("the request failed")
	}
	defer resp.Body.Close()
	lookup := strings.HasPrefix(path, "/lookup/")
	switch {
	case lookup && (resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone):
		// The database answers 404 for a module version it does not have; the go command reads 404 and 410 alike
		// (HTTPError.Is in src/cmd/go/internal/web/api.go).
		o.notFound.Store(true)
		return nil, errors.New("no record")
	case resp.StatusCode != http.StatusOK:
		o.unreachable.Store(true)
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil || len(data) > maxAnswer {
		o.unreachable.Store(true)
		return nil, errors.New("the answer cannot be read")
	}
	if lookup {
		if err := o.db.cosigned(data); err != nil {
			return nil, err
		}
	}
	return data, nil
}

// cosigned checks that the tree head of a lookup answer carries a valid signature of every key after the first.
// The client of x/mod checks the first one.
func (d *DB) cosigned(data []byte) error {
	_, _, tree, err := tlog.ParseRecord(data)
	if err != nil {
		return errors.New("the lookup answer is malformed")
	}
	for _, v := range d.cosigners {
		if _, err := note.Open(tree, v); err != nil {
			return errors.New("the tree head lacks a valid signature of a pinned key")
		}
	}
	return nil
}

// ReadConfig returns the pinned key, or the latest tree head from the database. No stored tree head is the empty
// tree, which every tree extends.
func (o *ops) ReadConfig(file string) ([]byte, error) {
	switch file {
	case "key":
		return []byte(o.db.keys[0]), nil
	case o.db.name + "/latest":
		data, err := o.db.state.SumDBLatest(o.ctx, o.db.name)
		if errors.Is(err, store.ErrNotFound) {
			return []byte{}, nil
		}
		return data, err
	}
	return nil, errors.New("unknown config file")
}

// WriteConfig stores the newer tree head next in place of old. The client calls it only for a tree head it verified to
// extend old; the store refuses a tree head that is not larger, so no caller can roll it back.
func (o *ops) WriteConfig(file string, old, next []byte) error {
	if file != o.db.name+"/latest" {
		return errors.New("unknown config file")
	}
	n, err := note.Open(next, o.db.verifiers)
	if err != nil {
		return err
	}
	tree, err := tlog.ParseTree([]byte(n.Text))
	if err != nil {
		return err
	}
	err = o.db.state.SwapSumDBLatest(o.ctx, o.db.name, old, next, tree.N)
	if errors.Is(err, store.ErrConflict) {
		return sumdb.ErrWriteConflict
	}
	return err
}

// ReadCache returns a verified answer from the database. Any error counts as not cached.
func (o *ops) ReadCache(file string) ([]byte, error) {
	return o.db.state.SumDBCache(o.ctx, file)
}

// WriteCache stores an answer that the client verified. A failed write costs a request later, nothing else.
func (o *ops) WriteCache(file string, data []byte) {
	if err := o.db.state.PutSumDBCache(o.ctx, file, data); err != nil && o.ctx.Err() == nil {
		o.db.logger.Warn("a verified answer of the Go checksum database cannot be stored")
	}
}

// Log drops the message: it can hold text from the database.
func (o *ops) Log(string) {}

// SecurityError marks the lookup. The message holds text from the database and is not logged; the caller raises
// the alert. It returns, so the client returns sumdb.ErrSecurity and mirror keeps running.
func (o *ops) SecurityError(string) {
	o.misbehavior.Store(true)
}
