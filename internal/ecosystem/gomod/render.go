// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package gomod

import (
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Render writes the answer to a list, .info, or @latest request. base is not used: the proxy protocol has no
// file URLs in its metadata.
func (a *Adapter) Render(w io.Writer, req ecosystem.Request, md ecosystem.Metadata, hidden map[string]bool,
	base string) error {
	t, err := reparse(req)
	if err != nil {
		return err
	}
	switch t.ep {
	case epList:
		return renderList(w, md, hidden)
	case epLatest:
		return renderLatest(w, t, md, hidden)
	case epInfo:
		return renderInfo(w, t, md, hidden)
	}
	return errors.New("gomod: .mod and .zip are files, which the core serves from the blob store")
}

// renderList writes the visible versions, one per line, in the order of the metadata
// (https://go.dev/ref/mod#goproxy-protocol). Only the version is written; an upstream field after it never
// reaches the client. An empty list is a valid answer: the go command then asks for @latest.
func renderList(w io.Writer, md ecosystem.Metadata, hidden map[string]bool) error {
	var b strings.Builder
	for _, v := range md.Versions {
		if _, ok := parseVersion(v.Version); !ok {
			return errors.New("gomod: the metadata holds a version that is not canonical")
		}
		if !hidden[v.Version] {
			b.WriteString(v.Version)
			b.WriteByte('\n')
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// renderInfo writes the upstream .info unchanged when its version is visible.
func renderInfo(w io.Writer, t target, md ecosystem.Metadata, hidden map[string]bool) error {
	if len(md.Versions) != 1 || md.Versions[0].Version != t.version {
		return errors.New("gomod: the metadata does not belong to this request")
	}
	if hidden[t.version] {
		return ecosystem.ErrHidden
	}
	_, err := w.Write(md.Raw)
	return err
}

// latestInfo is the .info document that mirror writes for @latest.
type latestInfo struct {
	Version string
	Time    string `json:",omitempty"`
}

// renderLatest writes the .info form of the newest visible version, chosen as the go command chooses "latest":
// the highest release, else the highest pre-release, else the highest pseudo-version
// (https://go.dev/ref/mod#version-queries). Retractions are not read: they are in the go.mod file of the newest
// version, which this adapter does not fetch for @latest.
func renderLatest(w io.Writer, t target, md ecosystem.Metadata, hidden map[string]bool) error {
	if len(md.Versions) == 0 {
		return ecosystem.Errorf(ecosystem.CodeNotFound, "the upstream has no version of module %s", t.module)
	}
	best, ok := newestVisible(md.Versions, hidden)
	if !ok {
		return ecosystem.ErrHidden
	}
	doc := latestInfo{Version: best.Version}
	if !best.Published.IsZero() {
		doc.Time = best.Published.UTC().Format(time.RFC3339)
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

// newestVisible returns the visible version that the go command takes for "latest".
func newestVisible(versions []ecosystem.Version, hidden map[string]bool) (ecosystem.Version, bool) {
	var (
		best     ecosystem.Version
		bestSV   semver
		bestRank = -1
	)
	for _, v := range versions {
		sv, ok := parseVersion(v.Version)
		if !ok || hidden[v.Version] {
			continue
		}
		r := rank(sv, v.Version)
		if r > bestRank || r == bestRank && compareVersions(sv, bestSV) > 0 {
			best, bestSV, bestRank = v, sv, r
		}
	}
	return best, bestRank >= 0
}

// rank orders the classes of "latest": release over pre-release over pseudo-version.
func rank(sv semver, version string) int {
	switch {
	case isPseudo(version):
		return 0
	case len(sv.pre) > 0:
		return 1
	}
	return 2
}
