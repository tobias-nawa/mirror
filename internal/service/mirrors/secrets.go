// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package mirrors

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"strings"

	"github.com/tobias-nawa/mirror/internal/service"
)

// The limits of upstream_ca_pem (docs/concepts/08-api.md, "Requests and answers").
const (
	maxCAPEM   = 64 << 10
	maxCACerts = 10
)

// errSecretReference is the answer to a secret that names a file or a variable of the host.
var errSecretReference = service.NewProblem(service.ProblemSecretReference, "upstream_secret takes the secret "+
	"itself; a value that starts with file: or env: would make mirror read a file or a variable of the host. Only "+
	"the config file names a reference")

// checkSecret checks upstream_secret. A reference is refused first, so that no caller learns whether mirror could
// read it. Any other secret is refused too: the database has no encrypted storage for a secret yet, and a secret in
// it would be readable in every backup. A mirror with credentials is set in the config file, with a reference. The
// value is never repeated.
//
// TODO(#309): store a literal secret encrypted in the node once its storage exists.
func checkSecret(v *string) error {
	switch {
	case v == nil:
		return nil
	case strings.HasPrefix(*v, "file:") || strings.HasPrefix(*v, "env:"):
		return errSecretReference
	}
	return service.Invalid("/upstream_secret", "upstream credentials are not supported through the API yet: "+
		"set them in the config file with a file: or env: reference; remove upstream_secret")
}

// checkCA checks upstream_ca_pem: 1 to 10 CERTIFICATE blocks that parse, at most 64 KiB, and nothing else, so a
// private key pasted with the certificates is refused and not stored. The CA belongs to a private host, as
// upstream_ca_file does in the file.
func checkCA(k Keys) error {
	v, set := k["upstream_ca_pem"].(string)
	if !set {
		return nil
	}
	if k.text("upstream_private_host") == "" {
		return service.Invalid("/upstream_ca_pem", "needs upstream_private_host, the exact host of upstream; "+
			"add it, or remove upstream_ca_pem")
	}
	if len(v) > maxCAPEM {
		return service.Invalid("/upstream_ca_pem", "holds more than 64 KiB; send only the certificates of the "+
			"certificate authority")
	}
	errOther := service.Invalid("/upstream_ca_pem", "must be 1 to 10 certificates in PEM and nothing else")
	rest, n := []byte(v), 0
	for {
		// pem.Decode skips text before a block; the API refuses it instead, so nothing but the blocks is stored.
		rest = bytes.TrimLeft(rest, " \t\r\n")
		if len(rest) == 0 {
			break
		}
		var block *pem.Block
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return errOther
		}
		if block, rest = pem.Decode(rest); block == nil {
			return errOther
		}
		if block.Type != "CERTIFICATE" || len(block.Headers) > 0 {
			return service.Invalid("/upstream_ca_pem", "holds a PEM block that is not a certificate; send only "+
				"CERTIFICATE blocks, never a private key")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return service.Invalid("/upstream_ca_pem", "holds a certificate that does not parse; send the "+
				"certificates in PEM")
		}
		if n++; n > maxCACerts {
			return service.Invalid("/upstream_ca_pem", "holds more than 10 certificates; send only the "+
				"certificates of the certificate authority")
		}
	}
	if n == 0 {
		return errOther
	}
	return nil
}
