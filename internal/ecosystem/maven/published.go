// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package maven

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// ModTimeFetcher is a Fetcher that also reads the Last-Modified time of an upstream file. maven-metadata.xml states
// no publish time of a version, so the adapter takes the Last-Modified time of the POM as the publish time of a
// version and that of a file as the publish time of the file. A Fetcher without this method gives no publish time,
// and the policy blocks every version with publish-time-missing.
//
// The choice of this source is open for a decision. TODO(#40): record it in docs/decisions/, and move this interface
// into the ecosystem package when the core implements it.
type ModTimeFetcher interface {
	ecosystem.Fetcher
	// ModTime returns the time of the Last-Modified header (RFC 9110, section 8.8.2) of a 2xx answer to a HEAD
	// request for source, in UTC. It is zero when the answer has no such header or one that is not an HTTP-date.
	// An error answer never gives a time: Maven Central sends a Last-Modified with its 404 page too. When the
	// upstream does not have the file, the error matches ecosystem.ErrNotFound.
	ModTime(ctx context.Context, source string) (time.Time, error)
}

// Limits on the publish times of a version list.
const (
	// maxTimedVersions bounds the POMs whose time one version list asks for: twice the 2068 versions of the largest
	// list found on Maven Central on 2026-12-18. The newest versions by Maven's order are asked for first; an older
	// version past the limit has no time in the list, and is decided by its own time when a client asks for it.
	// Starting value.
	maxTimedVersions = 4096
	// timeWorkers bounds the requests for times that run at once. Starting value.
	timeWorkers = 16
)

// firstPublish is the earliest publish time the adapter takes: the Maven release history lists no release before
// 2002 (https://maven.apache.org/docs/history.html), and the oldest files on Maven Central carry 2005. An earlier
// time, such as the 1970 a server sends for an unknown date, is no publish time: as a time it would pass every
// cooldown.
var firstPublish = time.Date(2002, 1, 1, 0, 0, 0, 0, time.UTC)

// modTime asks f for the Last-Modified time of source. It is zero when f cannot tell or the time is before
// firstPublish. The error matches ecosystem.ErrNotFound when the upstream does not have the file.
func modTime(ctx context.Context, f ecosystem.Fetcher, source string) (time.Time, error) {
	mt, ok := f.(ModTimeFetcher)
	if !ok {
		return time.Time{}, nil
	}
	t, err := mt.ModTime(ctx, source)
	if err != nil {
		return time.Time{}, err
	}
	if t.Before(firstPublish) {
		return time.Time{}, nil
	}
	return t.UTC(), nil
}

// publishTimes returns the Last-Modified time of the POM of each version in versions, by version. It asks for the
// newest maxTimedVersions versions only, timeWorkers at a time. A version without a POM gets no time. Any other
// failed request fails the whole list: a version left out on a passing error would change which version a build
// resolves.
//
// TODO(#40): the core caches these times, so a version list does not ask the upstream up to 4096 times per request.
func (a *Adapter) publishTimes(ctx context.Context, f ecosystem.Fetcher, t target,
	versions []string) (map[string]time.Time, error) {
	order := slices.Clone(versions)
	slices.SortStableFunc(order, func(x, y string) int { return a.compare(y, x) })
	if len(order) > maxTimedVersions {
		order = order[:maxTimedVersions]
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		first error
	)
	times := make(map[string]time.Time, len(order))
	jobs := make(chan string)
	for range min(timeWorkers, len(order)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for v := range jobs {
				pub, err := modTime(ctx, f, t.pomPath(v))
				if errors.Is(err, ecosystem.ErrNotFound) {
					err = nil
				}
				mu.Lock()
				if err != nil && first == nil {
					first = err
					cancel()
				}
				times[v] = pub
				mu.Unlock()
			}
		}()
	}
	for _, v := range order {
		if ctx.Err() != nil {
			break
		}
		jobs <- v
	}
	close(jobs)
	wg.Wait()
	if first != nil {
		return nil, first
	}
	return times, ctx.Err()
}
