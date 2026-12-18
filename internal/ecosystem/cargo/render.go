// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package cargo

import (
	"bytes"
	"errors"
	"io"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Render writes config.json or an index file. config.json is mirror's own and points the downloads to base. An
// index file keeps the lines of the versions in md that are not hidden and have a hash, byte for byte and in the
// order of the upstream file, so every field cargo reads, "cksum" and "yanked" included, is what the upstream
// stated. Every other line is left out. The answer is built in memory first, so an error never leaves half a file
// with the client.
func (a *Adapter) Render(w io.Writer, req ecosystem.Request, md ecosystem.Metadata, hidden map[string]bool,
	base string) error {
	t, err := a.reparse(req)
	if err != nil {
		return err
	}
	var out []byte
	switch t.ep {
	case epConfig:
		out, err = renderConfig(base, req.AnonymousPull)
	case epIndex:
		out, err = a.renderIndex(t.name, req.Package, md, hidden)
	default:
		return errors.New("cargo: a crate file is served by the core from the blob store")
	}
	if err != nil {
		return err
	}
	_, err = w.Write(out)
	return err
}

// renderIndex writes the shown lines of the index file of crate, each with a line feed. It returns ErrHidden when
// no line is shown: every version the file could name is hidden or has no hash, which the core blocks.
func (a *Adapter) renderIndex(crate, pkg string, md ecosystem.Metadata, hidden map[string]bool) ([]byte, error) {
	show := shownVersions(md, pkg, hidden)
	lines, _, err := a.parseIndex(md.Raw, crate)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	for _, l := range lines {
		if s, ok := show[l.vers]; !ok || s.path != downloadPath(l.name, l.vers) || s.hash != l.cksum {
			continue
		}
		b.Write(l.raw)
		b.WriteByte('\n')
	}
	if b.Len() == 0 {
		return nil, ecosystem.ErrHidden
	}
	return b.Bytes(), nil
}

// shown is the file of a version that the answer may list.
type shown struct {
	path, hash string
}

// shownVersions returns the versions of md that the answer may list: of the crate pkg, not hidden, and with
// exactly one file that has a sha256. A line is listed only when its file path and checksum are the ones the core
// decided on.
func shownVersions(md ecosystem.Metadata, pkg string, hidden map[string]bool) map[string]shown {
	show := make(map[string]shown, len(md.Versions))
	for _, v := range md.Versions {
		if v.Package != pkg || hidden[v.Version] || len(v.Files) != 1 || hidden[v.Files[0].Path] {
			continue
		}
		for _, h := range v.Files[0].Hashes {
			if h.Algorithm == HashSHA256 && h.Value != "" {
				show[v.Version] = shown{path: v.Files[0].Path, hash: h.Value}
			}
		}
	}
	return show
}
