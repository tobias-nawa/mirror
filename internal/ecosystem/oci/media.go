// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oci

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// The manifest media types this adapter serves: the OCI image manifest and index
// (https://github.com/opencontainers/image-spec/blob/main/media-types.md) and the Docker image manifest and manifest
// list of schema 2, which Docker Hub still serves for older images. Signatures and attestations are OCI image
// manifests with an artifactType. The Docker schema 1 manifest is refused: it has no content digest of its own.
const (
	MediaOCIManifest    = "application/vnd.oci.image.manifest.v1+json"
	MediaOCIIndex       = "application/vnd.oci.image.index.v1+json"
	MediaDockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
	MediaDockerList     = "application/vnd.docker.distribution.manifest.list.v2+json"
)

// mediaTypes lists the served manifest media types, in the order of ManifestAccept.
var mediaTypes = []string{MediaOCIIndex, MediaOCIManifest, MediaDockerList, MediaDockerManifest}

// ManifestAccept is the Accept header for a manifest request to the upstream. The specification asks a client to
// list the types it supports; a registry answers a type outside the list with another manifest or an error.
var ManifestAccept = strings.Join(mediaTypes, ", ")

// errMediaType refuses a manifest without a served media type.
var errMediaType = errors.New("oci: the manifest has no media type that mirror serves")

// MediaType returns the media type of a manifest from its mediaType field. A manifest without the field, with
// another type, with a schemaVersion other than 2, or larger than ecosystem.MaxManifestSize is refused: the core
// then serves nothing, because a Content-Type that does not match the content makes the client read another
// structure than the one it verified.
func (a *Adapter) MediaType(manifest []byte) (string, error) { return mediaType(manifest) }

func mediaType(manifest []byte) (string, error) {
	if len(manifest) > ecosystem.MaxManifestSize {
		return "", errMediaType
	}
	h, err := headOf(manifest)
	if err != nil || h.schemaVersion != 2 || !slices.Contains(mediaTypes, h.mediaType) {
		return "", errMediaType
	}
	return h.mediaType, nil
}

// head holds the two top-level fields that name the structure of a manifest or an index.
type head struct {
	schemaVersion int
	mediaType     string
}

// doubled reports whether key is a second spelling of one of names after seen.
func doubled(key string, seen map[string]bool, names []string) bool {
	for _, name := range names {
		if strings.EqualFold(key, name) && (key != name || seen[name]) {
			return true
		}
	}
	return false
}

// errHead refuses a document whose top-level fields cannot be read without doubt.
var errHead = errors.New("oci: the document is no JSON object with one schemaVersion and one mediaType")

// singleKeys reports whether doc is one JSON object in which each of names appears at most once, and only in its
// own spelling. encoding/json matches a key without regard to case and keeps the last of two equal keys, while a
// client may take the first or match case: a document with a second spelling of a key is refused, so mirror and the
// client cannot read two values from the same bytes.
func singleKeys(doc []byte, names ...string) bool {
	// Unmarshal checks that doc is one JSON object, so the scan below reads well-formed tokens.
	var top map[string]json.RawMessage
	if err := json.Unmarshal(doc, &top); err != nil || top == nil {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(doc))
	_, err := dec.Token()
	seen := map[string]bool{}
	for err == nil && dec.More() {
		var tok json.Token
		tok, err = dec.Token()
		key, ok := tok.(string)
		var skip json.RawMessage
		if err != nil || !ok || dec.Decode(&skip) != nil || doubled(key, seen, names) {
			return false
		}
		seen[key] = true
	}
	return err == nil
}

// headOf reads schemaVersion and mediaType from the top level of doc, which singleKeys checks first.
func headOf(doc []byte) (head, error) {
	if !singleKeys(doc, "schemaVersion", "mediaType") {
		return head{}, errHead
	}
	var h struct {
		SchemaVersion int    `json:"schemaVersion"`
		MediaType     string `json:"mediaType"`
	}
	if err := json.Unmarshal(doc, &h); err != nil {
		return head{}, errHead
	}
	return head{h.SchemaVersion, h.MediaType}, nil
}
