// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package release

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
	"unicode"
	"unicode/utf8"
)

// UpdatedFile is the name of the file that `mirror update` writes into the data folder before the restart. The new
// version reads it at its start, writes the audit log entry update.install, and removes it
// (docs/concepts/15-updates.md, mirror update).
const UpdatedFile = "updated"

// maxUpdated bounds the file; its fields are short.
const maxUpdated = 4 << 10

// Updated is the content of the file updated.
type Updated struct {
	// From and To are the old and the new version.
	From string `json:"from"`
	To   string `json:"to"`
	// Pinned is true when the person named the version with --version.
	Pinned bool `json:"pinned"`
	// SkipCooldown is true when the person installed it before its cooldown passed.
	SkipCooldown bool `json:"skip_cooldown"`
	// Restore is the file name of the backup of --restore, or empty.
	Restore string `json:"restore,omitempty"`
	// Time is when the update swapped the program, UTC.
	Time time.Time `json:"time"`
	// Account is the operating system account that ran mirror update.
	Account string `json:"account"`
}

// Marshal returns the file content.
func (u Updated) Marshal() ([]byte, error) {
	if err := u.check(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(u)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// ParseUpdated reads the file content: one JSON object with the fields of Updated and no other.
func ParseUpdated(data []byte) (Updated, error) {
	if len(data) > maxUpdated {
		return Updated{}, fmt.Errorf("the file %s has more than %d bytes", UpdatedFile, maxUpdated)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var u Updated
	if err := dec.Decode(&u); err != nil {
		return Updated{}, fmt.Errorf("the file %s is not valid: %w", UpdatedFile, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Updated{}, fmt.Errorf("the file %s has data after its object", UpdatedFile)
	}
	if err := u.check(); err != nil {
		return Updated{}, err
	}
	return u, nil
}

func (u Updated) check() error {
	if _, err := parseVersion(u.To); err != nil {
		return fmt.Errorf("the file %s: %w", UpdatedFile, err)
	}
	for _, f := range []string{u.From, u.Account, u.Restore} {
		if !plainField(f) {
			return fmt.Errorf("the file %s has a field that is too long or holds a control character", UpdatedFile)
		}
	}
	if u.From == "" || u.Account == "" || u.Time.IsZero() {
		return fmt.Errorf("the file %s misses the old version, the account, or the time", UpdatedFile)
	}
	return nil
}

// plainField allows UTF-8 text of at most 256 bytes without control and format characters: an account name on
// Windows may hold a space or a letter outside ASCII. The audit log checks the text again with its own rules.
func plainField(s string) bool {
	if len(s) > 256 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// CheckTag refuses a version that is not a tag of a release of mirror.
func CheckTag(v string) error {
	_, err := parseVersion(v)
	return err
}
