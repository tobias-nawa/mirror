// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"fmt"
	"path/filepath"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/feed"
	"github.com/tobias-nawa/mirror/internal/service"
)

// feedTempDir is the folder next to the database that holds the archive of the export while an update reads it.
const feedTempDir = "feed-tmp"

// feedRunner is the updater of the malware feed: started with the node, stopped before the database closes.
type feedRunner struct {
	feed   *feed.Feed
	cancel context.CancelFunc
	done   chan struct{}
}

// openFeed builds the malware feed of the configured mirrors on the database. opts.feedClient and opts.feedURL
// replace the client and the address of the OSV export in tests.
func (n *node) openFeed(log *audit.Log, opts startOptions) (*feed.Feed, error) {
	s := n.settings()
	dir := filepath.Join(filepath.Dir(n.paths.database), feedTempDir)
	if err := ensureFolder(dir); err != nil {
		return nil, fmt.Errorf("the temp folder of the malware feed: %w", err)
	}
	client := opts.feedClient
	if client == nil {
		c, err := feed.NewClient(int64(s.Feed.MaxArchiveSize))
		if err != nil {
			return nil, err
		}
		client = c
	}
	var types []string
	for _, name := range sortedNames(s.Mirrors) {
		types = append(types, s.Mirrors[name].Type)
	}
	return feed.New(context.Background(), feed.Options{Store: n.st, Client: client, BaseURL: opts.feedURL,
		Types: types, MaxAge: s.Feed.MaxAge, Audit: service.FeedAuditWithAlerts(log, time.Now, n.alerts),
		AlertsLogged: n.alerts != nil, TempDir: dir, Logger: n.log, MaxArchiveSize: int64(s.Feed.MaxArchiveSize), MaxChanged: s.Feed.MaxChangedRecords})
}

// startFeed starts the hourly update of the feed. The first update runs at once.
func (n *node) startFeed() {
	if n.feed == nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &feedRunner{feed: n.feed, cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(r.done)
		r.feed.Run(ctx)
	}()
	n.updater = r
}

// cancelFeed tells the updater to stop. A stop calls it first, so the update ends while the ports drain.
func (n *node) cancelFeed() {
	if n.updater != nil {
		n.updater.cancel()
	}
}

// waitFeed waits for the updater that cancelFeed stopped, until ctx ends.
func (n *node) waitFeed(ctx context.Context) error {
	r := n.updater
	if r == nil {
		return nil
	}
	n.updater = nil
	// An updater that ended is never reported as late, also when ctx ended as well: select picks at random.
	select {
	case <-r.done:
		return nil
	default:
	}
	select {
	case <-r.done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("the malware feed update did not stop in time: %w", ctx.Err())
	}
}
