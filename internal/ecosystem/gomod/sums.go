// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package gomod

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// maxRecordBytes bounds one record of the checksum database. A record is two go.sum lines of about 100 bytes
// each (https://go.dev/ref/mod#checksum-database). Starting value.
const maxRecordBytes = 16 << 10

// sha256Size is the length of an h1 hash before base64: h1 is SHA-256 (https://go.dev/ref/mod#go-sum-files).
const sha256Size = 32

// Sums reads the checksum database (https://go.dev/ref/mod#checksum-database). internal/gosumdb implements it on
// internal/upstream: it fetches $base/lookup/$module@$version, with module and version case-encoded, verifies
// the signed tree head and the proof that the record is in the log, and only then returns the record.
type Sums interface {
	// Lookup returns the record data of one module version: its go.sum lines, one for the zip and one for
	// the go.mod file. When there is no verified record of the version, because the database has none, cannot be
	// reached, or sent one that fails a check, the error wraps ecosystem.ErrNotFound, and the files of the version
	// get no hash (decision 0042).
	Lookup(ctx context.Context, module, version string) ([]byte, error)
}

// files returns the .mod and .zip of the version of t, with the hashes from the checksum database when the
// adapter has one and the database knows the version. A private module is never looked up: the public database
// does not have it, and the lookup would tell the database its path (decision 0042).
func (a *Adapter) files(ctx context.Context, t target, private bool) ([]ecosystem.File, error) {
	mod := t.with(epMod, t.version).source()
	zip := t.with(epZip, t.version).source()
	files := []ecosystem.File{{Path: mod, Source: mod}, {Path: zip, Source: zip}}
	if a.sums == nil || private {
		return files, nil
	}
	rec, err := a.sums.Lookup(ctx, t.module, t.version)
	if errors.Is(err, ecosystem.ErrNotFound) {
		return files, nil
	}
	if err != nil {
		return nil, err
	}
	zipHash, modHash, err := parseRecord(rec, t.module, t.version)
	if err != nil {
		e := ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable,
			"the checksum database sent an invalid record for module %s version %s", t.module, t.version)
		e.Err = err
		return nil, e
	}
	if modHash != "" {
		files[0].Hashes = []ecosystem.Hash{{Algorithm: HashMod, Value: modHash}}
	}
	if zipHash != "" {
		files[1].Hashes = []ecosystem.Hash{{Algorithm: HashZip, Value: zipHash}}
	}
	return files, nil
}

// parseRecord reads the go.sum lines of a record: "<module> <version> h1:<base64>" for the zip and
// "<module> <version>/go.mod h1:<base64>" for the go.mod file (https://go.dev/ref/mod#go-sum-files). A line with
// another algorithm is skipped: the reference reserves h2 and later for a future hash. A line about another
// module or version, whatever its algorithm, a second value for the same file, or a value that is not a base64
// SHA-256 is an error.
// A missing line leaves that hash empty.
func parseRecord(data []byte, module, version string) (zipHash, modHash string, err error) {
	if len(data) > maxRecordBytes {
		return "", "", errors.New("the record is too large")
	}
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Split(line, " ")
		if len(fields) != 3 || fields[0] != module {
			return "", "", errors.New("a line is not a go.sum line of this module")
		}
		var dst *string
		switch fields[1] {
		case version:
			dst = &zipHash
		case version + "/go.mod":
			dst = &modHash
		default:
			return "", "", errors.New("a line names another version")
		}
		value, ok := strings.CutPrefix(fields[2], "h1:")
		if !ok {
			continue
		}
		if !validH1(value) {
			return "", "", errors.New("a value is not a base64 SHA-256")
		}
		if *dst != "" && *dst != value {
			return "", "", errors.New("two values for the same file")
		}
		*dst = value
	}
	return zipHash, modHash, nil
}

// validH1 reports a value that decodes, in standard base64 with padding, to exactly one SHA-256 and has one text
// form only. The length check comes first because the decoder skips carriage returns and line feeds.
func validH1(value string) bool {
	if len(value) != base64.StdEncoding.EncodedLen(sha256Size) {
		return false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(value)
	return err == nil && len(raw) == sha256Size
}
