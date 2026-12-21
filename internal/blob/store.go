// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/tobias-nawa/mirror/internal/fileperm"
)

// Errors that Open returns. Each one stops the start of mirror.
var (
	// ErrLocked means another process holds the storage folder.
	ErrLocked = errors.New("storage folder is in use by another process; stop it or choose another storage folder")
	// ErrLayout means the folder holds something the layout does not define.
	ErrLayout = errors.New("storage folder does not have the expected layout")
	// ErrPermissions means a folder or file is open to other accounts or has another owner.
	ErrPermissions = errors.New("storage folder is open to other accounts")
)

// markerName is the version marker of the layout (decision 0030). The open handle on it is also the lock that keeps a
// second process out, so the folder holds no other file of its own.
const markerName = "layout-version"

// layoutVersion is the content of the marker for the layout of docs/concepts/09-storage-and-cache.md.
var layoutVersion = []byte("1\n")

// Folders and files get these modes on creation, never by a later chmod (rule 9 of docs/concepts/09-storage-and-cache.md).
// On Windows the storage folder gets a protected access list from fileperm.Mkdir, and every folder and file below
// inherits it.
const (
	dirMode  fs.FileMode = 0o700
	fileMode fs.FileMode = 0o600
)

// layoutDirs are the folders of the layout, parents first.
var layoutDirs = []string{"blobs", dirBlobs, dirTmp, "quarantine", dirQuarantine}

// Store is an open storage folder. One process holds it from Open to Close. Its methods are safe for concurrent use.
type Store struct {
	root   *os.Root
	marker *os.File
	// One root per folder of the layout, opened by Open once the folders are checked.
	tmp, blobs, quar *os.Root
	locks            digestLocks
	// shards holds a shardKey for each shard folder whose rights passed the check, so a folder is checked once.
	shards sync.Map
	// key is the key of encrypted blobs, nil when the store was opened without one.
	key *Key
	// replacing is set by ReplaceKey: the key id is written, not compared.
	replacing bool
	// rename is os.Root.Rename of root; a test sets a rename that fails, as Windows can over an open file.
	rename func(oldname, newname string) error
}

// Open checks and prepares the storage folder at dir, an absolute path. It creates the folder, private, if its parent
// exists, takes the lock, checks the layout and the rights, and removes the temp files a crash left behind. It must run
// before any download starts. A store opened by Open stores no encrypted blob, and an encrypted blob fails its check
// in it; OpenWithKey opens a store that has the key.
func Open(dir string) (*Store, error) {
	return open(dir, nil, false)
}

// OpenWithKey is Open for a store that also writes and reads encrypted blobs with k (decision 0026). The store keeps
// k until Close.
func OpenWithKey(dir string, k *Key) (*Store, error) {
	if k == nil {
		return nil, ErrNoKey
	}
	return open(dir, k, false)
}

// HasKey reports whether the store was opened with the key of encrypted blobs, so it can write them.
func (s *Store) HasKey() bool { return s.key != nil }

// open opens the store. replacing skips the check of the key id, for the KeyReplacer only.
func open(dir string, k *Key, replacing bool) (*Store, error) {
	if k != nil {
		// One cipher before the folder is touched: a key that cannot be used stops the start, before any blob is
		// read with it.
		if _, err := fileAEAD(k, make([]byte, saltSize)); err != nil {
			return nil, fmt.Errorf("the key of encrypted blobs cannot be used: %w", err)
		}
	}
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("storage folder %q is not an absolute path", dir)
	}
	if err := fileperm.Mkdir(dir); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("create storage folder: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open storage folder: %w", err)
	}
	s := &Store{root: root, key: k, replacing: replacing, rename: root.Rename}
	if err := s.prepare(dir); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

// prepare runs the start checks of Open in order. The lock comes first, so two processes never prepare one folder.
func (s *Store) prepare(dir string) error {
	if err := checkMode(s.root, ".", "."); err != nil {
		return err
	}
	marker, err := lockMarker(s.root, dir)
	if err != nil {
		return err
	}
	s.marker = marker
	// The check reads the held handle: on Windows the lock refuses every other open of the marker.
	if err := checkHandle(markerName, marker); err != nil {
		return err
	}
	if err := s.checkMarker(); err != nil {
		return err
	}
	if err := s.makeDirs(); err != nil {
		return err
	}
	if err := s.checkEntries(); err != nil {
		return err
	}
	if err := s.openAreas(); err != nil {
		return err
	}
	if err := s.cleanTmp(); err != nil {
		return err
	}
	return s.checkKeyID()
}

// Close releases the lock and the folder. A File that is still open stays readable; a Temp can only be discarded.
func (s *Store) Close() error {
	var errs []error
	for _, r := range []*os.Root{s.tmp, s.blobs, s.quar} {
		if r != nil {
			errs = append(errs, r.Close())
		}
	}
	if s.marker != nil {
		errs = append(errs, s.marker.Close())
	}
	errs = append(errs, s.root.Close())
	return errors.Join(errs...)
}

// checkMarker reads the version marker. An empty marker is a new folder, which must hold nothing else.
func (s *Store) checkMarker() error {
	got, err := io.ReadAll(io.NewSectionReader(s.marker, 0, int64(len(layoutVersion))+1))
	if err != nil {
		return fmt.Errorf("read %s: %w", markerName, err)
	}
	if bytes.Equal(got, layoutVersion) {
		return nil
	}
	if len(got) != 0 {
		return fmt.Errorf("%w: %s holds %q, this mirror knows layout %q", ErrLayout, markerName, got, layoutVersion)
	}
	entries, err := readDir(s.root, ".")
	if err != nil {
		return err
	}
	if len(entries) != 1 {
		return fmt.Errorf("%w: %s is empty but the folder holds %d other entries", ErrLayout, markerName, len(entries)-1)
	}
	if _, err := s.marker.WriteAt(layoutVersion, 0); err != nil {
		return fmt.Errorf("write %s: %w", markerName, err)
	}
	if err := s.marker.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", markerName, err)
	}
	return syncDir(s.root, ".")
}

// checkMarkerFile refuses a marker that is not a regular file, that is a link, or that is not the file the root
// saw under its name (li). A link could point to a blob, and the first start would then write the marker into it. On
// Windows the marker is opened by path, so the comparison ties the lock to the folder of the root.
func checkMarkerFile(li fs.FileInfo, f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("check %s: %w", markerName, err)
	}
	if !fi.Mode().IsRegular() || !li.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file (%s)", ErrLayout, markerName, li.Mode().Type())
	}
	if !os.SameFile(fi, li) {
		return fmt.Errorf("%w: %s changed while it was opened", ErrLayout, markerName)
	}
	return nil
}

// makeDirs creates the missing folders of the layout and checks each one. A folder that is a link, or a file in its
// place, stops the start.
func (s *Store) makeDirs() error {
	for _, d := range layoutDirs {
		if err := s.root.Mkdir(d, dirMode); err != nil && !errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("create %s: %w", d, err)
		}
		fi, err := s.root.Lstat(d)
		if err != nil {
			return fmt.Errorf("check %s: %w", d, err)
		}
		if !fi.IsDir() {
			return fmt.Errorf("%w: %s is not a folder (%s)", ErrLayout, d, fi.Mode().Type())
		}
		if err := checkMode(s.root, d, d); err != nil {
			return err
		}
	}
	return syncDir(s.root, ".")
}

// checkEntries refuses a folder that holds an entry the layout does not define.
func (s *Store) checkEntries() error {
	entries, err := readDir(s.root, ".")
	if err != nil {
		return err
	}
	for _, e := range entries {
		switch e.Name() {
		case markerName, keyIDName, replacedName, "blobs", dirTmp, "quarantine":
			continue
		}
		return fmt.Errorf("%w: unknown entry %q; move it out of the storage folder", ErrLayout, e.Name())
	}
	return nil
}

// cleanTmp removes every entry in tmp/. Nothing in it was verified, and no download runs before Open returns.
func (s *Store) cleanTmp() error {
	entries, err := readDir(s.tmp, ".")
	if err != nil {
		return err
	}
	for _, e := range entries {
		// RemoveAll removes a link itself, not its target.
		if err := s.tmp.RemoveAll(e.Name()); err != nil {
			return fmt.Errorf("remove leftover temp file: %w", err)
		}
	}
	return nil
}

// readDir lists a folder in name order.
func readDir(r *os.Root, name string) ([]fs.DirEntry, error) {
	f, err := r.Open(name)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", name, err)
	}
	defer func() { _ = f.Close() }()
	entries, err := f.ReadDir(-1)
	if err != nil {
		return nil, fmt.Errorf("list %s: %w", name, err)
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return entries, nil
}
