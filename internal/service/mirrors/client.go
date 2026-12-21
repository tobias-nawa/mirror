// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package mirrors

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"net/url"
	"strings"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
)

// ClientSetup is the address of a mirror and the settings of its package client (ClientSetup of api/openapi.yaml;
// docs/screens/client-setup.md). No snippet holds a token or turns the check of certificates off.
type ClientSetup struct {
	Mirror           string    `json:"mirror"`
	Type             string    `json:"type"`
	RepositoryURL    string    `json:"repository_url"`
	PullWithoutToken bool      `json:"pull_without_token"`
	Snippets         []Snippet `json:"snippets"`
	CA               CAInfo    `json:"ca"`
}

// Snippet is the text of one file of a client (Snippet of api/openapi.yaml).
type Snippet struct {
	Client  string `json:"client"`
	File    string `json:"file"`
	Content string `json:"content"`
}

// CAInfo says whether the client trusts the CA of mirror (CaInfo of api/openapi.yaml).
type CAInfo struct {
	Needed            bool   `json:"needed"`
	SHA256Fingerprint string `json:"sha256_fingerprint,omitempty"`
	Certificate       string `json:"certificate,omitempty"`
}

// caPath is the path of getCaCertificate.
const caPath = "/api/v1/ca-certificate"

// The placeholders of a snippet: the token is never in it, and the CA is where the user saved the file.
const (
	tokenHolder = "<token>"
	caHolder    = "<path of ca.crt>"
)

// ClientSetup returns the client setup of one mirror (getClientSetup). It changes nothing and writes no audit log
// entry.
func (o *Ops) ClientSetup(ctx context.Context, who service.APICaller, name string) (ClientSetup, error) {
	if err := o.api.Require(who, scopeRead); err != nil {
		return ClientSetup{}, err
	}
	s, m, err := o.find(name)
	if err != nil {
		return ClientSetup{}, err
	}
	repo := strings.TrimSuffix(s.RepositoryURL(), "/")
	u, perr := url.Parse(repo)
	if perr != nil || repo == "" || u.Host == "" {
		return ClientSetup{}, service.NewProblem(service.ProblemInternal, "the repository port has no address; "+
			"set repository.public_url or tls.names")
	}
	out := ClientSetup{Mirror: name, Type: m.Type, RepositoryURL: repo + pathOf(m, name),
		PullWithoutToken: m.PullWithoutToken}
	out.CA.Needed = s.Repository.TLS == config.TLSMirrorCA
	if out.CA.Needed {
		out.CA.Certificate = caPath
		if block, _ := pem.Decode(o.api.CACertificatePEM()); block != nil {
			sum := sha256.Sum256(block.Bytes)
			out.CA.SHA256Fingerprint = hex.EncodeToString(sum[:])
		}
	}
	out.Snippets = snippets(snippetInput{typ: m.Type, url: out.RepositoryURL, host: u.Hostname(), hostPort: u.Host,
		token: !m.PullWithoutToken, ca: out.CA.Needed, private: m.Policy.ServePrivateNamespaces})
	return out, nil
}
