// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"archive/zip"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/fileperm"
)

// archivePrefix starts the name of the temp file of an archive, so New finds the files an update left behind.
const archivePrefix = "feed-archive-"

// removeArchives removes the temp files of archives in dir.
func removeArchives(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("feed: read the temp folder: %w", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), archivePrefix) {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				return fmt.Errorf("feed: remove an archive left behind: %w", err)
			}
		}
	}
	return nil
}

// loadArchive downloads the all.zip archive of the directory of res into a private temp file, stores its MAL
// records, and removes the file. A record that the archive has in an older state than list, and a record that is
// stored with the same time already, is not stored.
func (f *Feed) loadArchive(ctx context.Context, res *Result, list []ModifiedID) error {
	stored, err := f.opts.Store.FeedRecordTimes(ctx, res.Ecosystem)
	if err != nil {
		return fmt.Errorf("feed: %w", err)
	}
	file, size, err := f.download(ctx, res.Ecosystem)
	if err != nil {
		return err
	}
	defer func() {
		// Windows removes no open file, so the file is closed first.
		_ = file.Close()
		_ = os.Remove(file.Name())
	}()
	listed := make(map[string]time.Time, len(list))
	for _, m := range list {
		listed[m.ID] = m.Modified
	}
	return f.readArchive(ctx, res, file, size, archiveTimes{listed: listed, stored: stored})
}

// download writes the archive of dir to a new private file in TempDir, at most MaxArchiveSize bytes.
func (f *Feed) download(ctx context.Context, dir string) (*os.File, int64, error) {
	// One limit for the whole download: a reload during it counts from the next one.
	limit := f.tuned().maxArchiveSize
	resp, err := f.get(ctx, dir, "all.zip", "")
	if err != nil {
		return nil, 0, fmt.Errorf("feed: the archive of %s: %w", dir, err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode != http.StatusOK:
		return nil, 0, fmt.Errorf("feed: the archive of %s: the export answered with status %d", dir, resp.StatusCode)
	case resp.ContentLength > limit:
		return nil, 0, fmt.Errorf("feed: the archive of %s has %d bytes, more than feed.max_archive_size (%d)", dir,
			resp.ContentLength, limit)
	}
	file, err := fileperm.Create(filepath.Join(f.opts.TempDir, archivePrefix+rand.Text()+".zip"))
	if err != nil {
		return nil, 0, fmt.Errorf("feed: create the temp file of the archive of %s: %w", dir, err)
	}
	n, err := io.Copy(file, &capReader{r: resp.Body, left: limit})
	if err != nil {
		_ = file.Close()
		_ = os.Remove(file.Name())
		if errors.Is(err, errTooLarge) {
			return nil, 0, fmt.Errorf("feed: the archive of %s is larger than feed.max_archive_size (%d)", dir,
				limit)
		}
		return nil, 0, fmt.Errorf("feed: the archive of %s: %w", dir, err)
	}
	return file, n, nil
}

// archiveTimes are the times of the list and of the stored records, by id.
type archiveTimes struct {
	listed, stored map[string]time.Time
}

// readArchive stores the MAL records of the zip archive r.
//
// Decision 0021 covers package archives, which internal/archive reads. This archive is no package: it is the feed
// data of one fixed host over HTTPS, read here with archive/zip over a private file, never into memory as a whole,
// and never extracted (decision 0046). The limits: checkDirectory bounds the central directory before archive/zip
// reads it; only entries named "MAL-<id>.json" are opened, each at most MaxRecordSize bytes after decompression and
// checked against its CRC-32 by archive/zip; no id twice; and the time limit of the update. The total read is
// bounded by the entries times MaxRecordSize.
func (f *Feed) readArchive(ctx context.Context, res *Result, r io.ReaderAt, size int64, times archiveTimes) error {
	dir := res.Ecosystem
	if err := checkDirectory(r, size); err != nil {
		return fmt.Errorf("feed: the archive of %s: %w", dir, err)
	}
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return fmt.Errorf("feed: the archive of %s is not a zip file: %w", dir, err)
	}
	w := f.newWriter(context.WithoutCancel(ctx), res)
	seen := map[string]bool{}
	for _, zf := range zr.File {
		id, ok := strings.CutSuffix(zf.Name, ".json")
		if !ok || !strings.HasPrefix(id, malPrefix) || f.skipTokenLike(res, id) {
			continue
		}
		b, err := f.readEntry(ctx, res.Type, zf, id, times.listed[id])
		if err == nil && seen[id] {
			err = fmt.Errorf("feed: the archive of %s has the record %s twice", dir, id)
		}
		if err != nil {
			return errors.Join(err, w.flush())
		}
		seen[id] = true
		// A record older than the list is fetched one by one afterwards.
		if t, ok := times.listed[id]; ok && b.rec.Modified.Before(t) {
			continue
		}
		if t, ok := times.stored[id]; !ok || !t.Equal(b.rec.Modified) {
			w.add(b)
		}
	}
	return w.flush()
}

// readEntry reads and builds the record id from one entry of the archive.
func (f *Feed) readEntry(ctx context.Context, typ string, zf *zip.File, id string, listed time.Time) (built, error) {
	dir := directories[typ]
	if err := ctx.Err(); err != nil {
		return built{}, fmt.Errorf("feed: the archive of %s: %w", dir, err)
	}
	if err := checkID(id); err != nil {
		return built{}, fmt.Errorf("feed: the archive of %s has an entry whose id %w", dir, err)
	}
	if zf.UncompressedSize64 > MaxRecordSize {
		return built{}, fmt.Errorf("feed: the entry %s of the archive of %s has %d bytes, the limit is %d", id, dir,
			zf.UncompressedSize64, MaxRecordSize)
	}
	rc, err := zf.Open()
	if err != nil {
		return built{}, fmt.Errorf("feed: the entry %s of the archive of %s: %w", id, dir, err)
	}
	defer rc.Close()
	data, err := io.ReadAll(&capReader{r: rc, left: MaxRecordSize})
	if err != nil {
		return built{}, fmt.Errorf("feed: the entry %s of the archive of %s: %w", id, dir, err)
	}
	return f.build(typ, id, data, listed)
}
