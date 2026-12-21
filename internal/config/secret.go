// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// SecretRef names where a secret is: a file or an environment variable (docs/concepts/07-configuration.md,
// Secrets). It never holds the secret, so it can be printed, logged, and shown in `mirror config show`.
type SecretRef struct {
	// Kind is "file" or "env", or "" when the key is not set.
	Kind string
	// Target is the absolute path of the file or the name of the variable.
	Target string
}

// String returns the reference as the file writes it, such as "env:MIRROR_OIDC_CLIENT_SECRET", or "".
func (r SecretRef) String() string {
	if r.Kind == "" {
		return ""
	}
	return r.Kind + ":" + r.Target
}

// MarshalText writes the reference, never a secret.
func (r SecretRef) MarshalText() ([]byte, error) { return []byte(r.String()), nil }

// IsSet reports whether the key names a secret.
func (r SecretRef) IsSet() bool { return r.Kind != "" }

// ReadSecret returns the secret that r names, as the start reads it: the value of the variable, or the content of
// the private file without one line break at the end. The error names the reference, never the secret; the caller
// clears the bytes when it is done.
func ReadSecret(r SecretRef) ([]byte, error) {
	switch r.Kind {
	case "env":
		v, ok := os.LookupEnv(r.Target)
		if !ok || v == "" {
			return nil, errors.New("the environment variable " + r.Target + " is not set or is empty")
		}
		return []byte(v), nil
	case "file":
		data, msg := readSecretFile(r.Target)
		if msg != "" {
			return nil, errors.New(filepath.Base(r.Target) + ": " + strings.TrimSuffix(msg, "."))
		}
		return data, nil
	}
	return nil, errors.New("no secret is named")
}

// msgNotARef is the message for a value that is not a reference. It does not repeat the value: a pasted password
// must not reach the terminal or the log.
const msgNotARef = "must be a reference (file: or env:). Move the value to a file, name the file."

// parseSecretRef reads "file:<absolute path>" or "env:<NAME>" and returns the message for a value it refuses.
func parseSecretRef(s string) (SecretRef, string) {
	if path, ok := strings.CutPrefix(s, "file:"); ok {
		if !validPath(path) || !filepath.IsAbs(path) {
			return SecretRef{}, "must name an absolute path after file:."
		}
		return SecretRef{Kind: "file", Target: path}, ""
	}
	if name, ok := strings.CutPrefix(s, "env:"); ok {
		if !validEnvName(name) {
			return SecretRef{}, "must name an environment variable after env: that matches [A-Z_][A-Z0-9_]*."
		}
		return SecretRef{Kind: "env", Target: name}, ""
	}
	return SecretRef{}, msgNotARef
}

// validEnvName reports whether s matches [A-Z_][A-Z0-9_]*, the names that every shell can set.
func validEnvName(s string) bool {
	if s == "" || len(s) > 255 || s[0] >= '0' && s[0] <= '9' {
		return false
	}
	return strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_')
	}) < 0
}
