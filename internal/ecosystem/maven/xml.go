// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package maven

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"
)

// Limits on an upstream maven-metadata.xml. The format sets none.
const (
	// maxMetadataBytes: Maven Central sent 93929 bytes for the 2068 versions of
	// com.google.apis:google-api-services-compute on 2026-12-18, the largest list found. Starting value.
	maxMetadataBytes = 8 << 20
	// maxVersions is 24 times those 2068 versions. Starting value.
	maxVersions = 50000
	// maxDepth bounds the nesting of elements. The document has 4 levels. Starting value.
	maxDepth = 16
	// maxTokens bounds the work of one parse. A version takes 3 tokens. Starting value.
	maxTokens = 16 * maxVersions
	// maxTextLen bounds the text of one element. Starting value.
	maxTextLen = 1024
)

// metadataNamespace is the namespace of the metadata model 1.1.0
// (https://maven.apache.org/ref/3-LATEST/maven-repository-metadata/repository-metadata.html). Maven Central
// writes the elements without one.
const metadataNamespace = "http://maven.apache.org/METADATA/1.1.0"

var (
	errDirective   = errors.New("the document has a DOCTYPE or another directive")
	errProcInst    = errors.New("the document has a processing instruction other than the XML declaration")
	errRoot        = errors.New("the root element is not metadata")
	errDuplicate   = errors.New("an element appears twice")
	errMixed       = errors.New("an element with text holds another element")
	errTooDeep     = errors.New("the elements are nested deeper than the limit")
	errTooMany     = errors.New("the document has more tokens than the limit")
	errNoVersions  = errors.New("the document has neither a versioning nor a plugins element")
	errOtherName   = errors.New("groupId or artifactId differs from the path, or is missing")
	errTextTooLong = errors.New("the text of an element is longer than the limit")
	errAfterRoot   = errors.New("data follows the root element")
)

// document is what mirror reads from a maven-metadata.xml. One file can hold the metadata of an artifact, the
// version list under <versioning>, and that of a group, the plugin prefixes under <plugins>: the path org/foo/bar
// is the artifact bar of org.foo and the group org.foo.bar (https://maven.apache.org/repositories/metadata.html).
// Every string is trimmed text of the upstream and still unchecked.
type document struct {
	groupID, artifactID          string
	latest, release, lastUpdated string
	versions                     []string
	plugins                      []plugin
	hasVersioning                bool
}

// plugin maps a plugin prefix, such as "dependency" in "mvn dependency:tree", to the artifactId of the plugin in the
// group of the file.
type plugin struct {
	prefix, artifactID string
}

// The elements whose text mirror reads, by their path below the root.
const (
	pathGroupID     = "groupId"
	pathArtifactID  = "artifactId"
	pathVersioning  = "versioning"
	pathVersions    = "versioning/versions"
	pathVersion     = "versioning/versions/version"
	pathLatest      = "versioning/latest"
	pathRelease     = "versioning/release"
	pathLastUpdated = "versioning/lastUpdated"
	pathPlugins     = "plugins"
	pathPlugin      = "plugins/plugin"
	pathPrefix      = "plugins/plugin/prefix"
	pathPluginID    = "plugins/plugin/artifactId"
)

// xmlParser holds the state of one parse.
type xmlParser struct {
	doc    document
	stack  []string // the local names of the open elements below the root
	seen   map[string]bool
	text   strings.Builder
	leaf   bool // the innermost open element is one whose text is read
	closed bool // the root element has ended
}

// parseMetadata reads a maven-metadata.xml of the artifact group:artifact with the token reader of encoding/xml.
// That reader never loads a DTD or an external entity and expands only the five entities of XML itself: a DOCTYPE
// comes back as a Directive token, which mirror refuses, and in strict mode an unknown entity is a syntax error
// (https://pkg.go.dev/encoding/xml#Decoder). A declared encoding other than UTF-8 is an error too, because the
// decoder has no CharsetReader. An element that appears twice where the model has one, such as a second
// <versioning>, makes the document unusable: mirror could not say which one Maven reads. Elements mirror does not
// read, <snapshot>, <snapshotVersions>, and the name of a plugin among them, are skipped. groupId and artifactId must
// name the artifact of the path when the file has a version list.
func parseMetadata(raw []byte, group, artifact string) (document, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = true
	p := &xmlParser{seen: map[string]bool{}}
	root := false
	for n := 0; ; n++ {
		if n > maxTokens {
			return document{}, errTooMany
		}
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return document{}, err
		}
		if !root {
			root, err = p.prolog(tok)
		} else {
			err = p.token(tok)
		}
		if err != nil {
			return document{}, err
		}
	}
	if !root || !p.doc.hasVersioning && !p.seen[pathPlugins] {
		return document{}, errNoVersions
	}
	if p.doc.hasVersioning && (p.doc.groupID != group || p.doc.artifactID != artifact) {
		return document{}, errOtherName
	}
	return p.doc, nil
}

// prolog reads the tokens before the root element and reports whether tok opens it.
func (p *xmlParser) prolog(tok xml.Token) (bool, error) {
	switch t := tok.(type) {
	case xml.StartElement:
		if t.Name.Local != "metadata" || (t.Name.Space != "" && t.Name.Space != metadataNamespace) {
			return false, errRoot
		}
		return true, nil
	case xml.CharData:
		if len(bytes.TrimSpace(t)) > 0 {
			return false, errRoot
		}
	case xml.ProcInst:
		if t.Target != "xml" {
			return false, errProcInst
		}
	case xml.Directive:
		return false, errDirective
	}
	return false, nil
}

// token reads one token inside the root element and after it. The decoder checks that the elements nest, so an
// end element closes the innermost open one. After the root ends, only comments and white space may follow.
func (p *xmlParser) token(tok xml.Token) error {
	switch t := tok.(type) {
	case xml.StartElement:
		if p.closed {
			return errAfterRoot
		}
		return p.start(t)
	case xml.EndElement:
		p.end()
	case xml.CharData:
		if p.closed && len(bytes.TrimSpace(t)) > 0 {
			return errAfterRoot
		}
		if p.leaf {
			if p.text.Len()+len(t) > maxTextLen {
				return errTextTooLong
			}
			p.text.Write(t)
		}
	case xml.ProcInst:
		return errProcInst
	case xml.Directive:
		return errDirective
	}
	return nil
}

// start opens an element. An element in another namespace than the one of the model is never read.
func (p *xmlParser) start(t xml.StartElement) error {
	if p.leaf {
		return errMixed
	}
	if len(p.stack) >= maxDepth {
		return errTooDeep
	}
	name := t.Name.Local
	if t.Name.Space != "" && t.Name.Space != metadataNamespace {
		name = "?" + name // "?" is not a name character, so no path below matches
	}
	p.stack = append(p.stack, name)
	path := strings.Join(p.stack, "/")
	switch path {
	case pathVersion:
		if len(p.doc.versions) >= maxVersions {
			return errTooMany
		}
		p.leaf = true
	case pathPlugin:
		if len(p.doc.plugins) >= maxVersions {
			return errTooMany
		}
		p.doc.plugins = append(p.doc.plugins, plugin{})
		delete(p.seen, pathPrefix)
		delete(p.seen, pathPluginID)
	case pathGroupID, pathArtifactID, pathLatest, pathRelease, pathLastUpdated, pathPrefix, pathPluginID:
		p.leaf = true
		fallthrough
	case pathVersioning, pathVersions, pathPlugins:
		if p.seen[path] {
			return errDuplicate
		}
		p.seen[path] = true
	}
	p.doc.hasVersioning = p.doc.hasVersioning || path == pathVersioning
	p.text.Reset()
	return nil
}

// end closes the innermost open element and keeps its text when it is one mirror reads.
func (p *xmlParser) end() {
	if len(p.stack) == 0 {
		p.closed = true
		return
	}
	path := strings.Join(p.stack, "/")
	p.stack = p.stack[:len(p.stack)-1]
	if !p.leaf {
		return
	}
	p.leaf = false
	text := strings.TrimSpace(p.text.String())
	switch path {
	case pathGroupID:
		p.doc.groupID = text
	case pathArtifactID:
		p.doc.artifactID = text
	case pathLatest:
		p.doc.latest = text
	case pathRelease:
		p.doc.release = text
	case pathLastUpdated:
		p.doc.lastUpdated = text
	case pathPrefix:
		p.doc.plugins[len(p.doc.plugins)-1].prefix = text
	case pathPluginID:
		p.doc.plugins[len(p.doc.plugins)-1].artifactID = text
	default:
		p.doc.versions = append(p.doc.versions, text)
	}
}
