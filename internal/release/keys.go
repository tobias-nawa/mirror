// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package release

// keyring holds the public keys inside the binary, in SSH wire form, one list per namespace: the release keys sign
// the manifest, the timestamp keys the timestamp (docs/concepts/15-updates.md, Keys). No setting, file, or
// environment variable adds a key.
type keyring struct {
	// release holds the main key, then the spare key.
	release [][]byte
	// timestamp holds the timestamp keys; a new one comes with a release next to the old one.
	timestamp [][]byte
}

// builtin is the keyring of this program. It is empty until the release keys exist, so every check fails closed
// with "no key built in". Tests replace it inside the package.
// TODO(#46): set the release keys and the timestamp key.
var builtin = keyring{}
