// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/store"
)

// The parts of the contract test environment for packages, storage, quarantine, and releases: a package with one
// version, a blob that a mirror uses, a new file in quarantine for each path of one, and a feed that lists every
// version, so that a release can be made.

func init() {
	writeBodies["checkVersions"] = `{"items":[{"package":"left-pad","version":"1.0.0"}]}`
	writeBodies["createMalwareRelease"] = `{"mirror":"npm-main","package":"release-{n}","version":"1.0.0",` +
		`"owner":"alice","reason":"contract test","expires":"{soon}"}`
}

// FeedReports lists every version in the feed, with one record.
func (inCooldown) FeedReports(context.Context, string, string, string) (policy.Feed, []string, error) {
	return policy.Feed{Status: policy.FeedListed, ReadAt: time.Now()}, []string{"MAL-2026-1"}, nil
}

// withParam adds a query parameter to target.
func withParam(target, param string) string {
	if strings.Contains(target, "?") {
		return target + "&" + param
	}
	return target + "?" + param
}

// inventoryTarget returns the path for a pattern of the packages of a mirror, a blob, a file in quarantine, or a release, and ""
// for any other pattern.
func (e *apiEnv) inventoryTarget(t *testing.T, pattern string) string {
	t.Helper()
	switch {
	case strings.HasPrefix(pattern, "/api/v1/mirrors/{mirror}/packages"), strings.HasPrefix(pattern,
		"/api/v1/mirrors/{mirror}/version"), strings.HasSuffix(pattern, "/{mirror}/package"):
		e.seedPackage(t)
		target := strings.Replace(pattern, "{mirror}", "npm-main", 1)
		switch {
		case strings.HasSuffix(pattern, "/package"), strings.HasSuffix(pattern, "/versions"):
			return target + "?package=left-pad"
		case strings.HasSuffix(pattern, "/version"):
			return target + "?package=left-pad&version=1.0.0"
		}
		return target
	case pattern == "/api/v1/storage/blobs/{sha256}":
		return strings.Replace(pattern, "{sha256}", e.evictable(t), 1)
	case strings.HasPrefix(pattern, "/api/v1/storage/blobs/{sha256}"):
		return strings.Replace(pattern, "{sha256}", e.seedPackage(t), 1)
	case strings.HasPrefix(pattern, "/api/v1/quarantine/{sha256}"):
		return strings.Replace(pattern, "{sha256}", e.quarantined(t), 1)
	case pattern == "/api/v1/malware-releases/{id}":
		return strings.Replace(pattern, "{id}", e.created(t, e.admin, "/api/v1/malware-releases",
			"createMalwareRelease"), 1)
	}
	return ""
}

// seedPackage stores left-pad 1.0.0 on npm-main once, with its file as a blob that the mirror uses, and returns
// the sha256 of the blob.
func (e *apiEnv) seedPackage(t *testing.T) string {
	t.Helper()
	data := []byte("left-pad 1.0.0")
	sum := sha256.Sum256(data)
	name := hex.EncodeToString(sum[:])
	ctx := context.Background()
	if _, err := e.st.BlobOf(ctx, name); err == nil {
		return name
	}
	at := time.Now().Add(-48 * time.Hour).UTC()
	key := store.PublishKey{Type: "npm", Package: "left-pad", Version: "1.0.0"}
	err := e.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		if err := a.PutPublishTime(ctx, store.PublishTime{PublishKey: key, Published: at, FirstSeen: at}); err != nil {
			return err
		}
		return a.PutHashRecord(ctx, store.HashRecord{HashKey: store.HashKey{Type: "npm", Package: "left-pad",
			Version: "1.0.0", File: "left-pad-1.0.0.tgz"}, SHA256: sum, Size: int64(len(data)), FirstSeen: at,
			Source: store.FromUpstream})
	})
	if err != nil {
		t.Fatal(err)
	}
	e.putBlob(t, data)
	if err := e.st.PutBlob(ctx, name, int64(len(data)), at); err != nil {
		t.Fatal(err)
	}
	if err := e.st.PutBlobUse(ctx, "npm-main", name, at, at); err != nil {
		t.Fatal(err)
	}
	return name
}

// putBlob stores data as a blob of this node and returns its digest.
func (e *apiEnv) putBlob(t *testing.T, data []byte) blob.Digest {
	t.Helper()
	sum := sha256.Sum256(data)
	d, err := blob.ParseDigest(hex.EncodeToString(sum[:]))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.blobs.Write(bytes.NewReader(data), blob.WriteOptions{MaxSize: 1 << 20, Expect: d}); err != nil {
		t.Fatal(err)
	}
	return d
}

// evictable stores a new blob that npm-main uses, and returns its name.
func (e *apiEnv) evictable(t *testing.T) string {
	t.Helper()
	e.samples++
	d := e.putBlob(t, []byte("evictable "+strconv.Itoa(e.samples)))
	if err := e.st.RecordStoredBlob(context.Background(), store.BlobServe{Mirror: "npm-main", SHA256: d.String(),
		Size: 12, At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	return d.String()
}

// quarantined puts a new file in quarantine on this node, with a mark for a reported version, and returns its name.
func (e *apiEnv) quarantined(t *testing.T) string {
	t.Helper()
	e.samples++
	data := []byte("reported " + strconv.Itoa(e.samples))
	d := e.putBlob(t, data)
	ctx := context.Background()
	if _, err := e.blobs.Quarantine(ctx, d); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	err := e.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		_, err := a.PutQuarantineMark(ctx, store.QuarantineMark{SHA256: sha256.Sum256(data), Type: "npm",
			Package: "reported", Version: strconv.Itoa(e.samples), Report: "MAL-2026-1", MarkedAt: now})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.PutQuarantineFile(ctx, store.QuarantineFile{SHA256: d.String(), Cause: store.CauseMalware,
		MovedAt: now}); err != nil {
		t.Fatal(err)
	}
	return d.String()
}
