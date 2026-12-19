// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package gosumdb

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// testName is the name of the fake checksum database. Its keys are made in each test run.
const testName = "sum.test"

// keyPair is a signer and the verifier key that goes with it.
type keyPair struct {
	signer note.Signer
	vkey   string
}

// ed25519Key returns a new Ed25519 key of the fake database.
func ed25519Key(t testing.TB) keyPair {
	t.Helper()
	skey, vkey, err := note.GenerateKey(rand.Reader, testName)
	if err != nil {
		t.Fatal(err)
	}
	s, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	return keyPair{s, vkey}
}

// mldsaKeyPair returns a new ML-DSA-44 key of the fake database. note has no exported generator for it, so the key
// is encoded here as note encodes it: algorithm byte 6, then the public key or the seed; the key hash is the first
// four bytes of SHA-256 over the name, a line feed, and the encoded public key.
func mldsaKeyPair(t testing.TB) keyPair {
	t.Helper()
	seed := make([]byte, mldsa.PrivateKeySize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
	if err != nil {
		t.Fatal(err)
	}
	const algMLDSA44 = 6
	pub := append([]byte{algMLDSA44}, priv.PublicKey().Bytes()...)
	sum := sha256.Sum256([]byte(testName + "\n" + string(pub)))
	hash := binary.BigEndian.Uint32(sum[:4])
	b64 := base64.StdEncoding.EncodeToString
	s, err := note.NewSigner(strings.Join([]string{"PRIVATE", "KEY", testName, fmt.Sprintf("%08x", hash),
		b64(append([]byte{algMLDSA44}, seed...))}, "+"))
	if err != nil {
		t.Fatal(err)
	}
	return keyPair{s, fmt.Sprintf("%s+%08x+%s", testName, hash, b64(pub))}
}

// fakeDB is a checksum database that serves lookups and tiles (https://go.dev/design/25530-sumdb). Its log only
// grows. A module version can get a second record; a lookup returns the last one.
type fakeDB struct {
	t       testing.TB
	signers []note.Signer
	srv     *httptest.Server

	mu      sync.Mutex
	records [][]byte
	hashes  []tlog.Hash
	byKey   map[string]int64
	// size, when not zero, is the tree size the database signs and serves, in place of the whole log.
	size int64
	// status, when not zero, is the status of every answer.
	status int
	// override, when set, is the answer to every lookup.
	override []byte
	// badTiles makes every tile answer the wrong hashes.
	badTiles bool
	// tileStatus, when not zero, is the status of every tile answer.
	tileStatus int

	requests atomic.Int32
}

func newFakeDB(t testing.TB, keys ...keyPair) *fakeDB {
	t.Helper()
	f := &fakeDB{t: t, byKey: map[string]int64{}}
	for _, k := range keys {
		f.signers = append(f.signers, k.signer)
	}
	f.srv = httptest.NewServer(f)
	t.Cleanup(f.srv.Close)
	return f
}

// add appends a record of module and version with two go.sum lines whose hashes are made from seed.
func (f *fakeDB) add(module, version, seed string) string {
	f.t.Helper()
	text := fmt.Sprintf("%s %s %s\n%s %s/go.mod %s\n", module, version, h1(seed+"zip"), module, version,
		h1(seed+"mod"))
	f.addText(module+"@"+version, text)
	return text
}

func (f *fakeDB) addText(key, text string) {
	f.t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	id := int64(len(f.records))
	hashes, err := tlog.StoredHashes(id, []byte(text), f.reader())
	if err != nil {
		f.t.Fatal(err)
	}
	f.records = append(f.records, []byte(text))
	f.hashes = append(f.hashes, hashes...)
	f.byKey[key] = id
}

// h1 is a value in the form of an h1 hash.
func h1(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return "h1:" + base64.StdEncoding.EncodeToString(sum[:])
}

func (f *fakeDB) reader() tlog.HashReader {
	return tlog.HashReaderFunc(func(indexes []int64) ([]tlog.Hash, error) {
		out := make([]tlog.Hash, len(indexes))
		for i, x := range indexes {
			if x < 0 || x >= int64(len(f.hashes)) {
				return nil, errors.New("no such hash")
			}
			out[i] = f.hashes[x]
		}
		return out, nil
	})
}

// treeNote signs the tree of the first n records with every key of the database.
func (f *fakeDB) treeNote(n int64) []byte {
	f.t.Helper()
	h, err := tlog.TreeHash(n, f.reader())
	if err != nil {
		f.t.Fatal(err)
	}
	msg, err := note.Sign(&note.Note{Text: string(tlog.FormatTree(tlog.Tree{N: n, Hash: h}))}, f.signers...)
	if err != nil {
		f.t.Fatal(err)
	}
	return msg
}

func (f *fakeDB) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.requests.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.status != 0 {
		w.WriteHeader(f.status)
		return
	}
	size := int64(len(f.records))
	if f.size != 0 {
		size = f.size
	}
	if rest, ok := strings.CutPrefix(r.URL.Path, "/lookup/"); ok {
		f.lookup(w, rest, size)
		return
	}
	if f.tileStatus != 0 {
		w.WriteHeader(f.tileStatus)
		return
	}
	tile, err := tlog.ParseTilePath(strings.TrimPrefix(r.URL.Path, "/"))
	if err != nil || tile.L < 0 {
		http.NotFound(w, r)
		return
	}
	data, err := tlog.ReadTileData(tile, f.reader())
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if f.badTiles {
		data[0] ^= 1
	}
	_, _ = w.Write(data)
}

func (f *fakeDB) lookup(w http.ResponseWriter, rest string, size int64) {
	if f.override != nil {
		_, _ = w.Write(f.override)
		return
	}
	epath, evers, _ := strings.Cut(rest, "@")
	path, err1 := module.UnescapePath(epath)
	vers, err2 := module.UnescapeVersion(evers)
	id, ok := f.byKey[path+"@"+vers]
	if err1 != nil || err2 != nil || !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	msg, err := tlog.FormatRecord(id, f.records[id])
	if err != nil {
		f.t.Error(err)
	}
	_, _ = w.Write(append(msg, f.treeNote(size)...))
}

// set changes the behavior of the database under its lock.
func (f *fakeDB) set(fn func(f *fakeDB)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}
