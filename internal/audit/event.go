// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/safetext"
)

// ErrSecret means a field of an event holds text in the form of a token. Append writes nothing, and the error does
// not show the text.
var ErrSecret = errors.New("the event holds a token")

// Event is what Append records. Every time and every actor comes from the caller. Empty text means the field does
// not apply.
type Event struct {
	Time  time.Time
	Kind  Kind
	Actor Actor
	Port  Port
	// Address is the address of the client, zero for a job of mirror.
	Address netip.Addr
	Mirror  string
	Package string
	Version string
	File    string
	// Code is the reason code (docs/concepts/04-policy-model.md); WouldBlock is the code of the block that dry run
	// did not apply.
	Code       string
	WouldBlock string
	// Reason is the reason a person wrote for a change.
	Reason string
	// Changes lists each changed key with its old and new value.
	Changes []Change
	// Notes are other facts of the event, such as an alert id or the two times of a changed publish time.
	Notes []Note
}

// Change is one changed key. A change with Secret set is stored as "(secret)" in place of each value that is not
// empty, so the entry shows that a secret changed and never shows it.
type Change struct {
	Key    string `json:"key"`
	Old    string `json:"old"`
	New    string `json:"new"`
	Secret bool   `json:"secret,omitempty"`
}

// Note is one named fact of an event. A note with Secret set is stored as "(secret)" when its value is not empty,
// as a change is: a failed login records that a password was given, never the password.
type Note struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Secret bool   `json:"secret,omitempty"`
}

// secretText stands for the value of a secret.
const secretText = "(secret)"

// Limits in bytes. A field from an upstream has a fixed limit, so that an entry, and each line of an export, stays
// small. They match the checks of table audit_log.
const (
	maxNode    = 64
	maxMirror  = 128
	maxName    = 1024
	maxVersion = 256
	maxCode    = 64
	maxReason  = safetext.MaxReason
	// MaxDetails bounds the JSON of the changes and notes of one entry.
	MaxDetails = 16 << 10
)

// CheckField refuses s as Append refuses it in the field name of an event: "package", "version", or "reason", or in
// the note "owner" of an exemption, which has the limit of a reason. An operation checks its input with it before it
// changes anything, so a change never fails on its own audit log entry. The error names the field and quotes nothing
// of s.
func CheckField(name, s string) error {
	limits := map[string]int{"package": maxName, "version": maxVersion, "reason": maxReason, "owner": maxReason}
	limit, ok := limits[name]
	if !ok {
		return fmt.Errorf("an event has no field %q to check", name)
	}
	return checkText("the "+name, s, limit)
}

// checkText refuses text by the rules of safetext.Check, and names what in the error.
func checkText(what, s string, limit int) error {
	err := safetext.Check(s, limit)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, safetext.ErrTooLong):
		return fmt.Errorf("%s has %d bytes; at most %d", what, len(s), limit)
	case errors.Is(err, safetext.ErrNotUTF8):
		return fmt.Errorf("%s is not UTF-8", what)
	case errors.Is(err, safetext.ErrToken):
		return fmt.Errorf("%s: %w", what, ErrSecret)
	}
	return fmt.Errorf("%s has a control character", what)
}

// checkCode refuses a code that is not lower-case letters, digits, and hyphens.
func checkCode(what, s string) error {
	if len(s) > maxCode {
		return fmt.Errorf("%s has %d bytes; at most %d", what, len(s), maxCode)
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return fmt.Errorf("%s %q is not a reason code", what, s)
		}
	}
	return nil
}

func (e Event) check() error {
	switch {
	case e.Time.IsZero():
		return errors.New("the event has no time")
	case !e.Kind.Known():
		return fmt.Errorf("the event has the unknown kind %q", e.Kind)
	case e.Actor.IsZero():
		return fmt.Errorf("event %s has no actor", e.Kind)
	case !e.Port.known():
		return fmt.Errorf("event %s has the unknown port %q", e.Kind, e.Port)
	case e.Address.Zone() != "":
		return fmt.Errorf("event %s has a client address with a zone", e.Kind)
	}
	if err := e.Actor.check(); err != nil {
		return fmt.Errorf("event %s: %w", e.Kind, err)
	}
	if strings.HasPrefix(e.Actor.text, addressPrefix) && e.Actor.text != Client(e.Address).text {
		return fmt.Errorf("event %s: the actor is a client address that differs from the address of the event",
			e.Kind)
	}
	for _, f := range []struct {
		what, v string
		limit   int
	}{
		{"the mirror", e.Mirror, maxMirror}, {"the package", e.Package, maxName}, {"the version", e.Version, maxVersion},
		{"the file", e.File, maxName}, {"the reason", e.Reason, maxReason},
	} {
		if err := checkText(f.what, f.v, f.limit); err != nil {
			return fmt.Errorf("event %s: %w", e.Kind, err)
		}
	}
	if err := errors.Join(checkCode("the code", e.Code), checkCode("the code of dry run", e.WouldBlock)); err != nil {
		return fmt.Errorf("event %s: %w", e.Kind, err)
	}
	return e.checkPackage()
}

// checkPackage refuses an event of a kind that names a package without the mirror and the package, and a served
// file without its version, file, and code.
func (e Event) checkPackage() error {
	isPackage := false
	for _, k := range packageKinds {
		isPackage = isPackage || k == e.Kind
	}
	switch {
	case isPackage && (e.Mirror == "" || e.Package == ""):
		return fmt.Errorf("event %s needs a mirror and a package", e.Kind)
	case e.Kind == PackageServe && (e.Version == "" || e.File == "" || e.Code == ""):
		return fmt.Errorf("event %s needs a version, a file, and a code", e.Kind)
	}
	return nil
}

// details is the JSON object of the changes and notes of an entry.
type details struct {
	Changes []Change `json:"changes,omitempty"`
	Notes   []Note   `json:"notes,omitempty"`
}

// encodeDetails returns the JSON of the changes and notes, with secrets replaced, or an error when a text is refused
// or the JSON is longer than MaxDetails.
func (e Event) encodeDetails() ([]byte, error) {
	d := details{Changes: make([]Change, 0, len(e.Changes)), Notes: make([]Note, 0, len(e.Notes))}
	for _, c := range e.Changes {
		if c.Secret {
			c.Old, c.New = hideSecret(c.Old), hideSecret(c.New)
		}
		d.Changes = append(d.Changes, c)
	}
	for _, n := range e.Notes {
		if n.Secret {
			n.Value = hideSecret(n.Value)
		}
		d.Notes = append(d.Notes, n)
	}
	for _, c := range d.Changes {
		if err := errors.Join(checkText("the key of a change", c.Key, maxName),
			checkText("the old value of "+c.Key, c.Old, MaxDetails), checkText("the new value of "+c.Key, c.New,
				MaxDetails)); err != nil {
			return nil, err
		}
	}
	for _, n := range d.Notes {
		if err := errors.Join(checkText("the name of a note", n.Name, maxName),
			checkText("the note "+n.Name, n.Value, MaxDetails)); err != nil {
			return nil, err
		}
	}
	b, err := json.Marshal(d)
	if err != nil {
		return nil, fmt.Errorf("encode the details: %w", err)
	}
	if len(b) > MaxDetails {
		return nil, fmt.Errorf("the changes and notes have %d bytes of JSON; at most %d", len(b), MaxDetails)
	}
	return b, nil
}

func hideSecret(v string) string {
	if v == "" {
		return ""
	}
	return secretText
}
