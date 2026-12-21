// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package alerts

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"unicode/utf8"

	"github.com/tobias-nawa/mirror/internal/safetext"
)

// Subject is what an alert is about (docs/concepts/12-alerts-and-metrics.md, "The alert model"). An empty field does
// not apply. A value from an upstream, such as a hash or a publish time, is never a field: it goes into the audit
// log entry of the event. Value and Limit are numbers that mirror measured or set.
type Subject struct {
	Mirror      string `json:"mirror,omitempty"`
	Type        string `json:"type,omitempty"`
	Package     string `json:"package,omitempty"`
	Version     string `json:"version,omitempty"`
	File        string `json:"file,omitempty"`
	Port        string `json:"port,omitempty"`
	Certificate string `json:"certificate,omitempty"`
	Setting     string `json:"setting,omitempty"`
	Token       string `json:"token,omitempty"`
	Node        string `json:"node,omitempty"`
	Value       string `json:"value,omitempty"`
	Limit       string `json:"limit,omitempty"`
	// Refused names the fields that were left out because they failed a check.
	Refused []string `json:"refused,omitempty"`
}

// MaxField is the most bytes of a field of a stored subject; a longer one is cut at a character boundary and ends in
// "...".
const MaxField = 200

// cutMark ends a field that was cut.
const cutMark = "..."

// field is one field of a subject with its name in the JSON.
type field struct {
	name string
	v    *string
	key  bool
}

func (s *Subject) fields() []field {
	return []field{{"mirror", &s.Mirror, true}, {"type", &s.Type, true}, {"package", &s.Package, true},
		{"version", &s.Version, true}, {"file", &s.File, true}, {"port", &s.Port, true},
		{"certificate", &s.Certificate, true}, {"setting", &s.Setting, true}, {"token", &s.Token, true},
		{"node", &s.Node, true}, {"value", &s.Value, false}, {"limit", &s.Limit, false}}
}

// keyName starts the input of a subject key, so a key of another version never gives the same bytes.
const keyName = "mirror alert key 1"

// key returns the subject key: the SHA-256 of the kind, the node of a node alert, and the full value of every key
// field, each with its length in 8 bytes first, so no field runs into the next. Two values that differ only after
// MaxField bytes give two keys. summary marks the key of the summary alert of a kind and a mirror.
func (s Subject) key(k, node string, summary bool) [32]byte {
	h := sha256.New()
	put := func(v string) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(v)))
		h.Write(n[:])
		h.Write([]byte(v))
	}
	put(keyName)
	put(k)
	put(node)
	if summary {
		put("summary")
	}
	for _, f := range s.fields() {
		if f.key {
			put(*f.v)
		}
	}
	return [32]byte(h.Sum(nil))
}

// stored returns the subject as it is stored and shown: each field that fails the text checks of the audit log is
// left out and named in Refused, and each longer than MaxField bytes is cut.
func (s Subject) stored() Subject {
	out := s
	out.Refused = nil
	for _, f := range out.fields() {
		v := *f.v
		if v == "" {
			continue
		}
		// The length is checked by the cut below, so the check of the text allows any length.
		if err := safetext.Check(v, len(v)); err != nil {
			*f.v = ""
			out.Refused = append(out.Refused, f.name)
			continue
		}
		*f.v = cut(v)
	}
	return out
}

// maxEscaped is the most bytes of a field in the JSON of a subject, after escaping: encoding/json writes <, >, &,
// U+2028, and U+2029 as six bytes each. With 12 fields at most this long, their names, and a full Refused list, the
// JSON stays below maxSubjectJSON, the limit of the table alerts.
const maxEscaped = 300

// cut cuts v at a character boundary, with cutMark at the end, to at most MaxField bytes and at most maxEscaped
// bytes in JSON. A value that cut returns comes back unchanged from a second cut.
func cut(v string) string {
	if len(v) <= MaxField && escapedLen(v) <= maxEscaped {
		return v
	}
	end := min(len(v), MaxField-len(cutMark))
	for end > 0 && (!utf8.RuneStart(v[end]) || escapedLen(v[:end]) > maxEscaped-len(cutMark)) {
		end--
	}
	return v[:end] + cutMark
}

// escapedLen is the length of v in JSON, without the quotes.
func escapedLen(v string) int {
	b, _ := json.Marshal(v) // a string always encodes
	return len(b) - 2
}

// fieldNames returns the names of the fields of a subject in the JSON.
func fieldNames() []string {
	var s Subject
	var out []string
	for _, f := range s.fields() {
		out = append(out, f.name)
	}
	return out
}

// encode returns the JSON of a stored subject.
func (s Subject) encode() []byte {
	b, _ := json.Marshal(s) // strings and a list of strings always encode
	return b
}

// maxSubjectJSON bounds the JSON of a stored subject that decode reads, as the table alerts does.
const maxSubjectJSON = 4096

var errSubject = errors.New("the subject of the alert is not a stored subject")

// decode reads the JSON of a stored subject. It refuses JSON that stored would not write: a field that is too long,
// an unknown field, or text that fails a check, so a damaged row is never shown as it is.
func decode(b []byte) (Subject, error) {
	if len(b) > maxSubjectJSON {
		return Subject{}, errSubject
	}
	var s Subject
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil {
		return Subject{}, fmt.Errorf("%w: %w", errSubject, err)
	}
	if d.More() || len(s.Refused) > len(s.fields()) {
		return Subject{}, errSubject
	}
	st := s.stored()
	if len(st.Refused) > 0 {
		return Subject{}, errSubject
	}
	want := st.fields()
	for i, f := range s.fields() {
		if *f.v != *want[i].v {
			return Subject{}, errSubject
		}
	}
	for i, r := range s.Refused {
		if !fieldName(r) || slices.Contains(s.Refused[:i], r) {
			return Subject{}, errSubject
		}
	}
	if len(s.Refused) == 0 {
		s.Refused = nil
	}
	return s, nil
}

func fieldName(name string) bool { return slices.Contains(fieldNames(), name) }
