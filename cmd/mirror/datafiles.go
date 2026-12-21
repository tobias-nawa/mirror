// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/fileperm"
	"github.com/tobias-nawa/mirror/internal/store"
)

// Files that mirror keeps in the folder of the database, next to it.
const (
	// nodeIDFile holds the id of this node, which every audit log entry of the node carries
	// (docs/concepts/06-architecture.md, "Agreed state and node state"). It is created at the first start.
	nodeIDFile = "node-id"
	// setupCodeFile holds the setup code while no user exists (docs/concepts/05-roles-and-auth.md, "First start").
	setupCodeFile = "setup-code"
)

// randomBytes is the size of the node id and of the setup code: 128 bits from crypto/rand, the value of the setup
// code in docs/concepts/05-roles-and-auth.md. For the node id it makes two equal ids in one cluster as unlikely as a
// guessed key.
const randomBytes = 16

// maxNodeID is the longest node id that audit.New accepts.
const maxNodeID = 64

// dataPaths are the absolute paths of the files and folders of the start settings.
type dataPaths struct {
	storage, database, keyFile, caDir string
}

// resolvePaths makes the paths of s absolute. A relative path counts from the working directory of the process
// (docs/use/config-reference.md), and the storage folder needs an absolute one.
func resolvePaths(s *config.Settings) (dataPaths, error) {
	var p dataPaths
	for _, f := range []struct {
		key string
		in  string
		out *string
	}{
		{"storage.dir", s.Storage.Dir, &p.storage},
		{"database.path", s.Database.Path, &p.database},
		{"database.key_file", s.Database.KeyFile, &p.keyFile},
		{"tls.ca_dir", s.TLS.CADir, &p.caDir},
	} {
		abs, err := filepath.Abs(f.in)
		if err != nil {
			return dataPaths{}, fmt.Errorf("%s: %w", f.key, err)
		}
		*f.out = abs
	}
	return p, nil
}

// ensureKey creates the key file of the database at the first start: when neither the database nor the key file
// exists (docs/concepts/07-configuration.md, "Secrets"). It never creates a key for a database that exists, because
// a new key cannot read it. It reports whether it created the key file.
func ensureKey(database, keyFile string) (bool, error) {
	keyExists, err := exists(keyFile)
	if err != nil || keyExists {
		return false, err
	}
	dbExists, err := exists(database)
	if err != nil {
		return false, err
	}
	if dbExists {
		return false, fmt.Errorf("the database %s exists and its key file %s does not. Restore the key file from "+
			"the backup; a new key cannot read the database", filepath.Base(database), filepath.Base(keyFile))
	}
	if err := ensureFolder(filepath.Dir(keyFile)); err != nil {
		return false, fmt.Errorf("database.key_file: %w", err)
	}
	return true, store.CreateKey(keyFile)
}

// exists reports whether a file or a link is at path. An error other than a missing file is returned: the start
// does not guess. A path below a file is refused with the same message on every system: Linux and macOS report it
// as ENOTDIR, while Windows reports ERROR_PATH_NOT_FOUND, which Go maps to fs.ErrNotExist.
func exists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if err == nil {
		return true, nil
	}
	if ferr := belowFolder(filepath.Dir(path)); ferr != nil {
		return false, fmt.Errorf("cannot use %s: %w", filepath.Base(path), ferr)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return false, fmt.Errorf("cannot read %s: %w", filepath.Base(path), pathless(err))
}

// belowFolder checks that the nearest part of dir that exists is a folder, so that the missing rest can be created.
// It names that part in full.
func belowFolder(dir string) error {
	for {
		info, err := os.Stat(dir)
		switch {
		case err == nil && info.IsDir():
			return nil
		case err == nil:
			return fmt.Errorf("%s is a file, not a folder", dir)
		case !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR):
			return fmt.Errorf("cannot read %s: %w", dir, pathless(err))
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
		dir = parent
	}
}

// ensureFolder creates dir and its missing parents, private, when dir is missing. It checks no folder that exists:
// only the storage folder, the folder of the database, the CA folder, and the folders mirror creates must be
// private, and their owners check them. A parent such as /srv with mode 0755 and owner root is fine
// (docs/use/config-reference.md, "Storage and database"). Errors name the folder in full, as the operator wrote it.
func ensureFolder(dir string) error {
	if err := fileperm.MkdirAll(dir); err != nil {
		return fmt.Errorf("create folder %s: %w", dir, pathless(err))
	}
	return nil
}

// pathless returns the cause of a file error without the path.
func pathless(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// loadNodeID reads the node id from path, or creates the file with a new random id at the first start. It reports
// whether it created the file.
func loadNodeID(path string) (string, bool, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		id := randomHex()
		return id, true, writePrivate(path, id)
	}
	if err != nil {
		return "", false, fmt.Errorf("read the node id: %w", pathless(err))
	}
	defer f.Close()
	if err := fileperm.Check(f); err != nil {
		return "", false, fmt.Errorf("node id file %s: %w", nodeIDFile, err)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxNodeID+2))
	if err != nil {
		return "", false, fmt.Errorf("read the node id: %w", pathless(err))
	}
	id := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	if !validNodeID(id) {
		return "", false, fmt.Errorf("node id file %s does not hold a node id. Restore it from the backup, or "+
			"remove it to give this node a new id", nodeIDFile)
	}
	return id, false, nil
}

// validNodeID applies the rule of audit.New: 1 to 64 lower-case letters, digits, and hyphens.
func validNodeID(id string) bool {
	if id == "" || len(id) > maxNodeID {
		return false
	}
	return strings.IndexFunc(id, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-'
	}) < 0
}

// randomHex returns randomBytes from crypto/rand in lower-case hex.
func randomHex() string {
	b := make([]byte, randomBytes)
	// crypto/rand.Read never returns an error (https://pkg.go.dev/crypto/rand#Read).
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// writePrivate creates path, readable by the user mirror runs as only, and writes value and a line break. It never
// replaces a file. A failed write removes the file, so no half written file is left.
func writePrivate(path, value string) error {
	f, err := fileperm.Create(path)
	if err != nil {
		return fmt.Errorf("create %s: %w", filepath.Base(path), pathless(err))
	}
	_, err = io.WriteString(f, value+"\n")
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return errors.Join(fmt.Errorf("write %s: %w", filepath.Base(path), pathless(err)), os.Remove(path))
	}
	return nil
}

// firstStart writes the setup code while no user exists, and removes a code that is left once a user exists
// (docs/concepts/05-roles-and-auth.md, "First start"). A start without users writes a new code, so a code that
// was read before the restart stops working.
func (n *node) firstStart() error {
	users, err := n.st.Users(context.Background())
	if err != nil {
		return err
	}
	path := filepath.Join(filepath.Dir(n.paths.database), setupCodeFile)
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove the old setup code: %w", pathless(err))
	}
	if len(users) > 0 {
		return nil
	}
	if err := writePrivate(path, randomHex()); err != nil {
		return err
	}
	n.log.Warn("no user exists: the setup code for the first admin is in this file", "path", path)
	return nil
}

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
	}
	k, err := blob.ReadKey(path)
	if err != nil {
		return nil, false, err
	}
	s, err := blob.OpenWithKey(p.storage, k)
	if errors.Is(err, blob.ErrWrongKey) {
		return nil, false, fmt.Errorf("%s does not belong to the storage folder. %s", blob.KeyFileName, msgReplaceKey)
	}
	return s, !keyExists, err
}

// msgReplacedDamaged is the way out for a record of a key replacement that cannot be read.
const msgReplacedDamaged = "Remove the file key-replaced from the storage folder, or restore it from the backup"

// auditKeyReplaced writes the entry storage.key-replace for the record that mirror storage replace-key left in the
// storage folder, and removes the record only after the entry committed. A record whose key is not the key of the
// store took no effect: it writes no entry and logs why. A run that an entry names already is not logged twice,
// for a start that stopped between the commit and the removal.
func (n *node) auditKeyReplaced(ctx context.Context, log *audit.Log) error {
	m, found, err := n.blobs.KeyReplacement()
	if err != nil {
		return fmt.Errorf("the record of a key replacement: %w. %s", err, msgReplacedDamaged)
	}
	if !found {
		return nil
	}
	actor, err := audit.ParseActor(m.Actor)
	if err != nil {
		return fmt.Errorf("the record of a key replacement: %w. %s", err, msgReplacedDamaged)
	}
	logged, err := keyReplaceLogged(ctx, log, m.Run)
	switch {
	case err != nil:
		return err
	case !m.Current:
		n.log.Warn("a key replacement did not take effect: the storage folder has another key; no audit log entry",
			"run", m.Run)
	case !logged:
		e := audit.Event{Time: time.Now(), Kind: audit.StorageKeyReplace, Actor: actor, Notes: []audit.Note{
			{Name: "run", Value: m.Run},
			{Name: "replaced", Value: m.Time.UTC().Format(time.RFC3339)},
			{Name: "removed", Value: strconv.FormatInt(m.Removed, 10)},
		}}
		err := n.st.WriteAudit(ctx, func(w *store.AuditWriter) error {
			_, err := log.Append(ctx, w, e)
			return err
		})
		if err != nil {
			return err
		}
		n.log.Info("logged the replacement of the key of encrypted blobs", "run", m.Run, "removed", m.Removed)
	}
	return n.blobs.DropKeyReplacement()
}

// keyReplaceLogged reports whether an entry storage.key-replace names the run.
func keyReplaceLogged(ctx context.Context, log *audit.Log, run string) (bool, error) {
	want := `{"name":"run","value":"` + run + `"}`
	c := audit.Cursor{}
	for {
		page, err := log.Query(ctx, audit.Filter{Kind: audit.StorageKeyReplace}, c, 0)
		if err != nil {
			return false, err
		}
		for _, e := range page.Entries {
			if strings.Contains(string(e.Details), want) {
				return true, nil
			}
		}
		if !page.More || len(page.Entries) == 0 {
			return false, nil
		}
		c = audit.Cursor{Before: page.Entries[len(page.Entries)-1].ID}
	}
}
