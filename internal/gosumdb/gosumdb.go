// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package gosumdb reads the Go checksum database (https://go.dev/ref/mod#checksum-database) for the Go adapter
// (decision 0042). It verifies the signed tree head with the pinned keys, the proof that a record is in the log, and
// the proof that every tree head mirror sees extends the one it stored. Only then does it return a record. The
// latest verified tree head and the verified answers are kept in the database, so a restart never rolls the tree
// head back.
package gosumdb

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/note"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/upstream"
)

// Host is the checksum database of the Go project, the default of GOSUMDB.
const Host = "sum.golang.org"

// DefaultURL is the address mirror reads the checksum database at.
const DefaultURL = "https://" + Host

// Keys are the verifier keys of sum.golang.org, as the go command of the Go version in go.mod pins them
// (knownGOSUMDB in src/cmd/go/internal/modfetch/key.go of Go 1.27.5): the Ed25519 key in use since Go 1.13, and
// the ML-DSA-44 key that the go command requires alongside it since Go 1.27.5. A tree head counts only when every
// key signed it.
var Keys = []string{
	"sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8",
	mldsaKey,
}

// AlertMisbehavior is the alert of a checksum database that signed two tree heads that do not extend each other,
// or a record that does not belong to the module version it was sent for.
const AlertMisbehavior = "checksum-database-misbehavior"

// Why a lookup returned no record. Each error also wraps ecosystem.ErrNotFound: without a verified record the
// files of the version have no upstream hash, and the core blocks them with hash-missing (decision 0042).
var (
	// ErrUnreachable means the database did not answer, or answered with an error status.
	ErrUnreachable = errors.New("the Go checksum database cannot be reached")
	// ErrUnverifiable means an answer failed a signature check or a proof, or mirror could not read or write the
	// state of the database.
	ErrUnverifiable = errors.New("the Go checksum database sent an answer that mirror cannot verify")
	// ErrMisbehavior means the database proved itself wrong: it signed a tree head that conflicts with one it
	// signed before, or a record for another module version. Every later lookup fails until mirror restarts.
	ErrMisbehavior = errors.New("the Go checksum database signed conflicting data")
	// ErrNoRecord means the database has no record of the module version, or the path or version cannot be named
	// in a lookup.
	ErrNoRecord = errors.New("the Go checksum database has no record of this module version")
)

// Limits of the client of the database. A lookup answer is two go.sum lines and a tree head with two signatures,
// about 4 KiB with the 2,420-byte ML-DSA-44 signature (FIPS 204, table 2); a tile is at most 256 hashes of 32 bytes
// (https://go.dev/design/25530-sumdb#checksum-database).
const (
	maxAnswer      = 64 << 10
	dialTimeout    = 30 * time.Second // the dial timeout of http.DefaultTransport
	tlsTimeout     = 10 * time.Second // the TLS handshake timeout of http.DefaultTransport
	headerTimeout  = 30 * time.Second
	requestTimeout = time.Minute
)

// Doer sends one HTTP request. The *upstream.Client of NewClient is the one mirror uses.
type Doer interface {
	Do(req *http.Request) (*http.Response, error)
}

// State is where the reader keeps the latest verified tree head and the verified answers. *store.Store implements
// it. A latest tree head that is not stored is an error that wraps store.ErrNotFound; a swap whose old value is
// not the stored one is an error that wraps store.ErrConflict.
type State interface {
	SumDBLatest(ctx context.Context, name string) ([]byte, error)
	SwapSumDBLatest(ctx context.Context, name string, old, next []byte, size int64) error
	SumDBCache(ctx context.Context, file string) ([]byte, error)
	PutSumDBCache(ctx context.Context, file string, data []byte) error
}

// Options configure a DB. State and Client are required.
type Options struct {
	State  State
	Client Doer
	// URL is the root of the database. Empty means DefaultURL.
	URL string
	// Keys replace the pinned Keys. Only tests set them: their database signs with keys of their own.
	Keys   []string
	Logger *slog.Logger
	// Alert keeps the alerts of the database: raised is true for a raise and false for a clear of the alert kind.
	// The caller writes their log lines. Nil means each alert is a log line of this package.
	Alert func(kind string, raised bool)
}

// DB reads the checksum database. It is safe for concurrent use.
type DB struct {
	state  State
	client Doer
	url    string
	keys   []string
	name   string
	// verifiers checks the tree head with the first key, the one the proofs are checked against; cosigners are the
	// other keys, which must have signed every tree head that comes from the database.
	verifiers note.Verifiers
	cosigners []note.Verifiers
	logger    *slog.Logger
	alert     func(kind string, raised bool)
	now       func() time.Time
	reach     reach
	// misbehaved is set by the first ErrMisbehavior and stays set until mirror restarts.
	misbehaved atomic.Bool
}

// New checks opts and returns the reader. It sends no request.
func New(opts Options) (*DB, error) {
	if opts.State == nil || opts.Client == nil {
		return nil, errors.New("gosumdb: the database and the HTTP client are required")
	}
	d := &DB{state: opts.State, client: opts.Client, url: strings.TrimSuffix(opts.URL, "/"), keys: opts.Keys,
		logger: opts.Logger, alert: opts.Alert, now: time.Now}
	if d.url == "" {
		d.url = DefaultURL
	}
	if len(d.keys) == 0 {
		d.keys = Keys
	}
	if d.logger == nil {
		d.logger = slog.Default()
	}
	for i, k := range d.keys {
		v, err := note.NewVerifier(k)
		if err != nil {
			return nil, fmt.Errorf("gosumdb: key %d: %w", i+1, err)
		}
		if i == 0 {
			d.name, d.verifiers = v.Name(), note.VerifierList(v)
			continue
		}
		if v.Name() != d.name {
			return nil, fmt.Errorf("gosumdb: key %d names another database", i+1)
		}
		d.cosigners = append(d.cosigners, note.VerifierList(v))
	}
	return d, nil
}

// NewClient returns the client that reaches sum.golang.org: HTTPS to that host on a public address only, no
// redirects, and the limits above.
func NewClient() (*upstream.Client, error) {
	return upstream.New(upstream.Options{
		Targets:               []upstream.Target{{Scheme: "https", Host: Host}},
		MaxBytes:              maxAnswer,
		DialTimeout:           dialTimeout,
		TLSHandshakeTimeout:   tlsTimeout,
		ResponseHeaderTimeout: headerTimeout,
		RequestTimeout:        requestTimeout,
		MaxRedirects:          0,
	})
}

// Lookup returns the verified go.sum lines of one module version: the line of the zip and the line of the go.mod
// file. module and version are in their decoded form. Without a verified record, the error wraps
// ecosystem.ErrNotFound and one of ErrNoRecord, ErrUnreachable, ErrUnverifiable, or ErrMisbehavior. When ctx ends
// first, the error wraps its error instead.
func (d *DB) Lookup(ctx context.Context, module, version string) ([]byte, error) {
	if d.misbehaved.Load() {
		return nil, noRecord(ErrMisbehavior)
	}
	// One client per lookup: the client of x/mod keeps every error it saw for the life of the client, and its
	// operations take no context. The verified state is in the database, so a new client loses nothing.
	if !lookupable(module, version) {
		d.logger.Warn("a module path or version cannot be looked up in the Go checksum database; the module " +
			"version is blocked with hash-missing")
		return nil, noRecord(ErrNoRecord)
	}
	o := &ops{db: d, ctx: ctx}
	c := sumdb.NewClient(o)
	zip, err := c.Lookup(module, version)
	var mod []string
	if err == nil {
		// The same record holds both lines; the client asks the database once.
		mod, err = c.Lookup(module, version+"/go.mod")
	}
	d.observe(ctx, o, err == nil)
	if err != nil {
		return nil, d.failed(ctx, o)
	}
	o.flush()
	var b strings.Builder
	for _, line := range append(zip, mod...) {
		b.WriteString(line + "\n")
	}
	return []byte(b.String()), nil
}

// lookupable reports a module path and version that the client of x/mod can name in a request: it checks them in
// the same way before it builds the path.
func lookupable(path, version string) bool {
	_, errPath := module.EscapePath(path)
	_, errVersion := module.EscapeVersion(version)
	return errPath == nil && errVersion == nil
}

// failed returns the error of a failed lookup, raises the alert of a misbehaving database, and logs the cause as
// a fixed text: the error of x/mod holds the module path and text from the database.
func (d *DB) failed(ctx context.Context, o *ops) error {
	switch {
	case o.misbehavior.Load():
		if !d.misbehaved.Swap(true) {
			d.raise(AlertMisbehavior, true, func() {
				d.logger.Error("alert: the Go checksum database signed a tree head that conflicts with the one "+
					"mirror stored, or a record for another module version; mirror uses no record of it until it "+
					"restarts", "alert", AlertMisbehavior)
			})
		}
		return noRecord(ErrMisbehavior)
	case ctx.Err() != nil:
		return fmt.Errorf("gosumdb: %w", ctx.Err())
	case o.notFound.Load():
		return noRecord(ErrNoRecord)
	case o.unreachable.Load():
		d.logger.Warn("the Go checksum database cannot be reached; the module version is blocked with hash-missing")
		return noRecord(ErrUnreachable)
	}
	d.logger.Warn("the Go checksum database sent an answer that fails a signature check or a proof, or its " +
		"state in the database cannot be read or written; the module version is blocked")
	return noRecord(ErrUnverifiable)
}

// raise hands a raise or clear of kind to Options.Alert, or writes its log line with line without one.
func (d *DB) raise(kind string, raised bool, line func()) {
	if d.alert != nil {
		d.alert(kind, raised)
		return
	}
	line()
}

func noRecord(why error) error {
	return fmt.Errorf("%w: %w", ecosystem.ErrNotFound, why)
}
