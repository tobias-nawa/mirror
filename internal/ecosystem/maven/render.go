// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package maven

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// lastUpdatedLen is the length of lastUpdated, yyyyMMddHHmmss in UTC
// (https://maven.apache.org/ref/3-LATEST/maven-repository-metadata/repository-metadata.html).
const lastUpdatedLen = 14

// Render writes maven-metadata.xml, its checksum files, or the checksum file of a file. base is not used: the
// layout has no URLs, and Maven builds every path from the repository URL it was given. Every value comes from the
// parsed upstream document, never as raw upstream text, and the answer is built in memory first, so an error never
// leaves half a file with the client.
func (a *Adapter) Render(w io.Writer, req ecosystem.Request, md ecosystem.Metadata, hidden map[string]bool,
	base string) error {
	t, err := a.reparse(req)
	if err != nil {
		return err
	}
	var out []byte
	switch t.ep {
	case epMetadata:
		out, err = a.renderMetadata(t, req.Package, md, hidden)
	case epMetadataSum:
		out, err = a.renderMetadata(t, req.Package, md, hidden)
		if err == nil {
			out = []byte(digest(t.sum, out))
		}
	case epFileSum:
		out, err = renderFileSum(t, req.Package, md, hidden)
	default:
		return errors.New("maven: a file is served by the core from the blob store")
	}
	if err != nil {
		return err
	}
	_, err = w.Write(out)
	return err
}

// renderMetadata writes the maven-metadata.xml mirror serves: groupId and artifactId, the versions of md that are
// not hidden in the order of the upstream list, latest and release, lastUpdated, and the plugin prefixes. It
// returns ErrHidden when the upstream lists versions, every one is hidden, and the file has no plugin prefixes.
//
// latest and release keep the upstream value when that version is served, and otherwise name the newest served
// version by Maven's order: Maven takes release as the version of a plugin that a build names without one
// (https://maven.apache.org/repositories/metadata.html), so it must be a version mirror serves. lastUpdated keeps
// the upstream value: the answer is then a function of the upstream file and the hidden versions, so the request for
// maven-metadata.xml and the request for its .sha1 get the same bytes and the same digest.
func (a *Adapter) renderMetadata(t target, pkg string, md ecosystem.Metadata, hidden map[string]bool) ([]byte, error) {
	doc, err := parseMetadata(md.Raw, t.groupID(), t.artifact)
	if err != nil {
		return nil, err
	}
	show := make(map[string]bool, len(md.Versions))
	for _, v := range md.Versions {
		if v.Package == pkg && !hidden[v.Version] {
			show[v.Version] = true
		}
	}
	var versions []string
	for _, v := range a.served(doc.versions) {
		if show[v] {
			versions = append(versions, v)
		}
	}
	plugins := servedPlugins(doc.plugins)
	if len(versions) == 0 && len(plugins) == 0 {
		return nil, ecosystem.ErrHidden
	}
	var b bytes.Buffer
	b.WriteString(xml.Header + "<metadata>\n")
	if len(versions) > 0 {
		element(&b, "  ", "groupId", doc.groupID)
		element(&b, "  ", "artifactId", doc.artifactID)
		b.WriteString("  <versioning>\n")
		element(&b, "    ", "latest", a.pick(doc.latest, versions))
		element(&b, "    ", "release", a.pick(doc.release, versions))
		b.WriteString("    <versions>\n")
		for _, v := range versions {
			element(&b, "      ", "version", v)
		}
		b.WriteString("    </versions>\n")
		if validLastUpdated(doc.lastUpdated) {
			element(&b, "    ", "lastUpdated", doc.lastUpdated)
		}
		b.WriteString("  </versioning>\n")
	}
	if len(plugins) > 0 {
		b.WriteString("  <plugins>\n")
		for _, p := range plugins {
			b.WriteString("    <plugin>\n")
			element(&b, "      ", "prefix", p.prefix)
			element(&b, "      ", "artifactId", p.artifactID)
			b.WriteString("    </plugin>\n")
		}
		b.WriteString("  </plugins>\n")
	}
	b.WriteString("</metadata>\n")
	return b.Bytes(), nil
}

// element writes one element with escaped text on its own line.
func element(b *bytes.Buffer, indent, name, text string) {
	b.WriteString(indent + "<" + name + ">")
	// EscapeText fails only when the writer fails, and a bytes.Buffer does not.
	_ = xml.EscapeText(b, []byte(text))
	b.WriteString("</" + name + ">\n")
}

// pick returns want when it is one of versions, and otherwise the newest of versions by Maven's order; of two that
// Maven calls equal, the first in the list.
func (a *Adapter) pick(want string, versions []string) string {
	best := versions[0]
	for _, v := range versions {
		if v == want {
			return want
		}
		if a.compare(v, best) > 0 {
			best = v
		}
	}
	return best
}

func validLastUpdated(s string) bool {
	if len(s) != lastUpdatedLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// servedPlugins returns the plugin prefixes with a valid prefix and artifactId, each prefix once. A prefix names a
// plugin, and the plugin and its versions are decided when Maven asks for them.
func servedPlugins(in []plugin) []plugin {
	var out []plugin
	seen := make(map[string]bool, len(in))
	for _, p := range in {
		if seen[p.prefix] || !idChars(p.prefix, true) || !artifactID(p.artifactID) {
			continue
		}
		seen[p.prefix] = true
		out = append(out, p)
	}
	return out
}

// renderFileSum writes the digest of the checksum file of a file, as the upstream states it, in lower-case hex. It
// returns ErrHidden when the version or the file is hidden, or the file has no hash: mirror serves no checksum of a
// file it does not serve.
//
// TODO(#40): the core serves a digest computed from the verified bytes of the file in place of this upstream value.
func renderFileSum(t target, pkg string, md ecosystem.Metadata, hidden map[string]bool) ([]byte, error) {
	if len(md.Versions) != 1 {
		return nil, errors.New("maven: the metadata of a file names one version")
	}
	v := md.Versions[0]
	file := t.docPath()
	if v.Package != pkg || v.Version != t.version || len(v.Files) != 1 || v.Files[0].Path != file {
		return nil, errors.New("maven: the metadata does not name the file of the request")
	}
	if hidden[v.Version] || hidden[file] || len(v.Files[0].Hashes) == 0 {
		return nil, ecosystem.ErrHidden
	}
	sum, err := parseSum(md.Raw, t.sum)
	if err != nil {
		return nil, err
	}
	return []byte(sum), nil
}
