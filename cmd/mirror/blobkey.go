// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/store"
)

// msgReplaceKey is the way out when the key of encrypted blobs is lost or does not match.
const msgReplaceKey = "Restore blob.key from the backup, or run mirror storage replace-key with mirror stopped: " +
	"the encrypted blobs are then fetched again"

// blobKeyPath is the key file of encrypted blobs, next to the key file of the database (decision 0072).
func blobKeyPath(p dataPaths) string {
	return filepath.Join(filepath.Dir(p.keyFile), blob.KeyFileName)
}

// openBlobs opens the storage folder with the key of encrypted blobs. It creates the key file when neither the file
// nor a key id in the storage folder exists: a key id without its key means the blobs it encrypted cannot be read,
// and a new key would not change that. A key that does not match the key id stops the start before a blob is read,
// so no blob moves to quarantine for it. It reports whether it created the key file.
func openBlobs(p dataPaths) (*blob.Store, bool, error) {
	path := blobKeyPath(p)
	keyExists, err := exists(path)
	if err != nil {
		return nil, false, err
	}
	created := false
	if !keyExists {
		idExists, err := exists(filepath.Join(p.storage, blob.KeyIDFileName))
		if err != nil {
			return nil, false, err
		}
		if idExists {
			return nil, false, fmt.Errorf("%s does not exist, and the storage folder holds blobs encrypted with "+
				"it. %s", blob.KeyFileName, msgReplaceKey)
		}
		if err := blob.CreateKey(path); err != nil {
			return nil, false, err
		}
		created = true
	}
	k, err := blob.ReadKey(path)
	if err != nil {
		return nil, false, err
	}
	s, err := blob.OpenWithKey(p.storage, k)
	if errors.Is(err, blob.ErrWrongKey) {
		return nil, false, fmt.Errorf("%s does not belong to the storage folder. %s", blob.KeyFileName, msgReplaceKey)
	}
	return s, created, err
}

// auditKeyReplaced writes the entry storage.key-replace for a key-replaced file that mirror storage replace-key
// left, and removes the file only after the entry committed: a replacement of the key is never missing from the
// log. A file that cannot be read stops the start.
func (n *node) auditKeyReplaced(ctx context.Context, log *audit.Log) error {
	path := filepath.Join(filepath.Dir(n.paths.database), keyReplacedFile)
	m, found, err := readKeyReplaced(path)
	if err != nil {
		return fmt.Errorf("%s next to the database: %w. Run mirror storage replace-key again, which writes it "+
			"anew", keyReplacedFile, err)
	}
	if !found {
		return nil
	}
	actor, err := audit.ParseActor(m.actor)
	if err != nil {
		return fmt.Errorf("%s next to the database: %w", keyReplacedFile, err)
	}
	e := audit.Event{Time: time.Now(), Kind: audit.StorageKeyReplace, Actor: actor, Notes: []audit.Note{
		{Name: "replaced", Value: m.time.UTC().Format(time.RFC3339)},
		{Name: "moved", Value: strconv.FormatInt(m.moved, 10)},
		{Name: "complete", Value: strconv.FormatBool(m.complete)},
	}}
	err = n.st.WriteAudit(ctx, func(w *store.AuditWriter) error {
		_, err := log.Append(ctx, w, e)
		return err
	})
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", keyReplacedFile, pathless(err))
	}
	n.log.Info("logged the replacement of the key of encrypted blobs", "moved", m.moved)
	return nil
}
