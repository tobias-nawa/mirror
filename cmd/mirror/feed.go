// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/feed"
	"github.com/tobias-nawa/mirror/internal/hostcall"
	"github.com/tobias-nawa/mirror/internal/installer"
	"github.com/tobias-nawa/mirror/internal/releasefiles"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
	"github.com/tobias-nawa/mirror/internal/updatecheck"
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

// jobRunner is a background job of the node that runs until it is cancelled.
type jobRunner struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// openUpdateCheck builds the daily check for a new release of mirror (docs/concepts/15-updates.md, The daily
// check) and writes the audit log entry of an update that `mirror update` left in the file updated, in the data
// folder of the installation. It runs after
// the audit log and the alerts are open. opts.updateSource and opts.updateCheck replace the release page and the
// keys in tests.
func (n *node) openUpdateCheck(opts startOptions) error {
	ctx := context.Background()
	dir := opts.updatedDir
	if dir == "" {
		var err error
		if dir, err = installedData(); err != nil {
			return err
		}
	}
	if dir != "" {
		e, err := updatecheck.RecordInstall(ctx, dir, n.st, n.audit, time.Now())
		if err != nil {
			return err
		}
		if e != nil {
			n.log.Info("recorded the update of mirror", "version", e.Version, "audit_id", e.ID)
		}
	}
	src := opts.updateSource
	if src == nil {
		client, err := releasefiles.NewClient()
		if err != nil {
			return err
		}
		src = releasefiles.Online{Client: client, Base: releasefiles.BaseURL}
	}
	floor, err := strconv.ParseUint(sequence, 10, 63)
	if err != nil {
		return fmt.Errorf("the sequence number built into this program, %q: %w", sequence, err)
	}
	n.update, err = updatecheck.New(updatecheck.Options{Store: n.st, Alerts: n.alerts, Source: src,
		Check: opts.updateCheck, Running: version, Floor: floor, Cooldown: n.globalCooldown,
		Enabled: func() bool { return n.settings().Update.Check }, Logger: n.log, Minute: updatecheck.PickMinute()})
	return err
}

// globalCooldown is policy.cooldown in force, which also holds back a new release of mirror (decision 0005).
func (n *node) globalCooldown() time.Duration {
	if c := n.settings().Policy.Cooldown; c != nil {
		return *c
	}
	return *config.Defaults().Policy.Cooldown
}

// startUpdateCheck starts the daily check; it skips each day while update.check is off.
func (n *node) startUpdateCheck() {
	if n.update == nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &jobRunner{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(r.done)
		n.update.Run(ctx)
	}()
	n.updateRun = r
}

// stopUpdateCheck stops the daily check and waits for a check in progress until ctx ends.
func (n *node) stopUpdateCheck(ctx context.Context) error {
	r := n.updateRun
	if r == nil {
		return nil
	}
	n.updateRun = nil
	r.cancel()
	select {
	case <-r.done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("the update check did not stop in time: %w", ctx.Err())
	}
}

// updateCheckCall answers the call update.check: the last result, or with now a check at once.
func (n *node) updateCheckCall(ctx context.Context, now bool) (hostcall.UpdateCheck, *hostcall.Error) {
	c := n.update
	enabled := n.settings().Update.Check
	if now && !enabled {
		return hostcall.UpdateCheck{}, &hostcall.Error{Code: hostcall.CodeInvalid,
			Message: "update.check is false, so mirror does not ask for new releases. Set it to true to check"}
	}
	var u store.UpdateCheck
	var err error
	if now {
		u, err = c.Once(ctx)
	} else if u, err = c.Last(ctx); errors.Is(err, store.ErrNotFound) {
		err = nil
	}
	if err != nil {
		n.log.Error("update check: the call failed", "error", err)
		return hostcall.UpdateCheck{}, &hostcall.Error{Code: hostcall.CodeInternal,
			Message: "the check failed; see the log of the server"}
	}
	out := hostcall.UpdateCheck{Enabled: enabled, Running: version, CheckedAt: u.CheckedAt, Outcome: u.Outcome,
		Reason: u.Reason, Freshness: u.Freshness, Newest: u.Version, Published: u.Published, Offered: u.Offered,
		GoodAt: u.GoodAt}
	if enabled {
		out.Next = c.NextCheck()
	}
	return out, nil
}

// installedData returns the data folder of the installation of mirror install that runs this program, where mirror
// update leaves the file updated, or "" for a program that mirror install did not place, which mirror update does
// not update.
func installedData() (string, error) {
	m, err := installer.CurrentMachine()
	if err != nil {
		return "", fmt.Errorf("cannot find the installation of this program: %w", err)
	}
	l, err := installer.FindInstallation(m.GOOS, m.Paths, m.Exe)
	if errors.Is(err, installer.ErrNotInstalled) {
		return "", nil
	}
	return l.Data, err
}
