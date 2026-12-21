// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"time"

	"github.com/tobias-nawa/mirror/internal/fileperm"
)

// keyReplacedFile is left next to the database by mirror storage replace-key, which runs with mirror stopped and
// cannot write the audit log itself. The next start writes its entry and removes it.
const keyReplacedFile = "key-replaced"

// The layout of keyReplacedFile: a magic, the time of the first run in Unix seconds, the number of blobs moved to
// quarantine, a byte that is 1 when the last run finished, the length of the actor, and the actor padded with
// zero bytes. One fixed size means a cut or a grown file is refused, not read in part.
const (
	keyReplacedMagic = "mirror-key-repl1"
	// maxActorText is "local:" and the 256 bytes of an id that audit accepts.
	maxActorText     = 6 + 256
	keyReplacedSize  = len(keyReplacedMagic) + 8 + 8 + 1 + 2 + maxActorText
	errKeyReplacedOf = "the file is not a record of a key replacement"
)

// keyReplaced is the content of keyReplacedFile.
type keyReplaced struct {
	time     time.Time
	moved    int64
	complete bool
	actor    string
}

// encode returns the fixed layout. An actor over maxActorText is cut, and the start then refuses it; actorOf keeps
// it within the limit.
func (m keyReplaced) encode() []byte {
	b := make([]byte, 0, keyReplacedSize)
	b = append(b, keyReplacedMagic...)
	b = binary.BigEndian.AppendUint64(b, uint64(max(m.time.Unix(), 0)))
	b = binary.BigEndian.AppendUint64(b, uint64(max(m.moved, 0)))
	done := byte(0)
	if m.complete {
		done = 1
	}
	b = append(b, done)
	actor := m.actor[:min(len(m.actor), maxActorText)]
	b = binary.BigEndian.AppendUint16(b, uint16(len(actor)))
	b = append(b, actor...)
	return append(b, make([]byte, keyReplacedSize-len(b))...)
}

// decodeKeyReplaced reads the fixed layout and refuses anything else.
func decodeKeyReplaced(b []byte) (keyReplaced, error) {
	bad := errors.New(errKeyReplacedOf)
	if len(b) != keyReplacedSize || string(b[:len(keyReplacedMagic)]) != keyReplacedMagic {
		return keyReplaced{}, bad
	}
	b = b[len(keyReplacedMagic):]
	secs, moved := binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:16])
	done, n := b[16], int(binary.BigEndian.Uint16(b[17:19]))
	actor, pad := b[19:], b[19:]
	if secs > math.MaxInt64 || moved > math.MaxInt64 || done > 1 || n == 0 || n > maxActorText {
		return keyReplaced{}, bad
	}
	actor, pad = actor[:n], pad[n:]
	if !bytes.Equal(pad, make([]byte, len(pad))) {
		return keyReplaced{}, bad
	}
	return keyReplaced{time: time.Unix(int64(secs), 0), moved: int64(moved), complete: done == 1,
		actor: string(actor)}, nil
}

// readKeyReplaced reads keyReplacedFile as blob reads its key id: a regular file, not a link, of the fixed size. It
// reports whether the file exists.
func readKeyReplaced(path string) (keyReplaced, bool, error) {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return keyReplaced{}, false, nil
	case err != nil:
		return keyReplaced{}, false, pathless(err)
	case !info.Mode().IsRegular():
		return keyReplaced{}, false, errors.New("the path is not a regular file")
	case info.Size() != int64(keyReplacedSize):
		return keyReplaced{}, false, errors.New(errKeyReplacedOf)
	}
	f, err := os.Open(path)
	if err != nil {
		return keyReplaced{}, false, pathless(err)
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return keyReplaced{}, false, errors.New("the file changed while it was opened")
	}
	if err := fileperm.Check(f); err != nil {
		return keyReplaced{}, false, err
	}
	b := make([]byte, keyReplacedSize+1)
	n, err := io.ReadFull(f, b)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		return keyReplaced{}, false, errors.New(errKeyReplacedOf)
	}
	m, err := decodeKeyReplaced(b[:n])
	return m, err == nil, err
}

// writeKeyReplaced writes m to path in one step: a private temp file in the same folder, synced, then renamed over
// path, and the folder synced. A crash leaves the old record or the new one, never a part.
func writeKeyReplaced(path string, m keyReplaced) error {
	var suffix [8]byte
	_, _ = rand.Read(suffix[:])
	tmp := filepath.Join(filepath.Dir(path), "."+keyReplacedFile+"."+hex.EncodeToString(suffix[:])+".tmp")
	f, err := fileperm.Create(tmp)
	if err != nil {
		return fmt.Errorf("create %s: %w", keyReplacedFile, pathless(err))
	}
	defer func() { _ = os.Remove(tmp) }()
	_, err = f.Write(m.encode())
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return fmt.Errorf("write %s: %w", keyReplacedFile, pathless(err))
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("write %s: %w", keyReplacedFile, pathless(err))
	}
	return syncFolder(filepath.Dir(path))
}
