// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package maven

import (
	"errors"
	"regexp"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Limits on a request path. The layout sets none.
const (
	// maxPathLen bounds the whole path. The path of the guava jar has 64 bytes. Starting value.
	maxPathLen = 1024
	// maxSegment: Maven saves a file under its name, and ext4, NTFS, and APFS take at most 255 bytes in one name.
	maxSegment = 255
	// maxVersionLen is the limit of version.MavenKey, which the core passes as the version rule.
	maxVersionLen = 256
)

// metadataName is the file name of the repository metadata (https://maven.apache.org/repositories/metadata.html).
const metadataName = "maven-metadata.xml"

// sumAlgorithms are the checksum files Maven Central serves next to a file, as the extension after the file name:
// .md5 and .sha1 for every file, .sha256 and .sha512 for some (tested with curl on 2026-12-18).
var sumAlgorithms = []string{"md5", HashSHA1, HashSHA256, HashSHA512}

// endpoint is one kind of request.
type endpoint int

const (
	epMetadata endpoint = iota + 1
	epMetadataSum
	epFile
	epFileSum
)

// target is a parsed request path.
type target struct {
	ep       endpoint
	group    string // the groupId as a path, its parts joined by "/"
	artifact string
	version  string // of a file
	file     string // the file name, without the extension of a checksum file
	sum      string // the algorithm of a checksum file; empty for another request
}

// docPath is the path of the document a request names: the metadata or the file, without a checksum extension.
func (t target) docPath() string {
	if t.ep == epMetadata || t.ep == epMetadataSum {
		return t.group + "/" + t.artifact + "/" + metadataName
	}
	return t.group + "/" + t.artifact + "/" + t.version + "/" + t.file
}

// path is the request path of t, built from the checked values.
func (t target) path() string {
	if t.sum == "" {
		return t.docPath()
	}
	return t.docPath() + "." + t.sum
}

// pomPath is the path of the POM of version v of the artifact of t.
func (t target) pomPath(v string) string {
	return t.group + "/" + t.artifact + "/" + v + "/" + t.artifact + "-" + v + ".pom"
}

// groupID is the groupId of t, with "." between its parts.
func (t target) groupID() string { return strings.ReplaceAll(t.group, "/", ".") }

// name is the Maven name of t before the name rule: "<groupId>:<artifactId>".
func (t target) name() string { return t.groupID() + ":" + t.artifact }

// Parse maps a request path to a request. Maven reads a repository with GET, and HEAD is the same request without
// a body. A deploy uses PUT, which a mirror does not take.
func (a *Adapter) Parse(method, path, accept string) (ecosystem.Request, error) {
	if method != "GET" && method != "HEAD" {
		return ecosystem.Request{}, notFound("a Maven repository mirror answers GET and HEAD only")
	}
	t, pkg, err := a.parsePath(path)
	if err != nil {
		return ecosystem.Request{}, err
	}
	req := ecosystem.Request{Kind: ecosystem.KindMetadata, Package: pkg, Version: t.version, Path: path}
	switch t.ep {
	case epMetadata:
		req.Form = MediaXML
	case epFile:
		req.Kind = ecosystem.KindFile
	default:
		req.Form = MediaText
	}
	return req, nil
}

// parsePath splits and checks a path, and returns the Maven name after the name rule with it.
func (a *Adapter) parsePath(path string) (target, string, error) {
	t, err := splitPath(path)
	if err != nil {
		return target{}, "", err
	}
	if t.ep != epFile && t.ep != epFileSum && versionDir(t.artifact) {
		return target{}, "", notFound("mirror serves no metadata of a version directory, such as the one of a " +
			"SNAPSHOT version")
	}
	if !groupPath(t.group) || !artifactID(t.artifact) {
		return target{}, "", notFound("the path holds no valid groupId and artifactId")
	}
	if t.ep == epFile || t.ep == epFileSum {
		if err := a.checkFile(t); err != nil {
			return target{}, "", err
		}
	}
	pkg, err := a.normalize(t.name())
	if err != nil || pkg == "" {
		return target{}, "", notFound("the name %s is refused by the name rule of the policy", t.name())
	}
	return t, pkg, nil
}

// splitPath splits a path into the parts of a metadata or a file request, unchecked.
func splitPath(path string) (target, error) {
	if len(path) > maxPathLen {
		return target{}, notFound("the path is longer than %d bytes", maxPathLen)
	}
	segs := strings.Split(path, "/")
	n := len(segs)
	base, sum := cutSum(segs[n-1])
	switch {
	case base == metadataName && n >= 3:
		t := target{ep: epMetadata, group: strings.Join(segs[:n-2], "/"), artifact: segs[n-2], sum: sum}
		if sum != "" {
			t.ep = epMetadataSum
		}
		return t, nil
	case base != metadataName && n >= 4:
		t := target{ep: epFile, group: strings.Join(segs[:n-3], "/"), artifact: segs[n-3], version: segs[n-2],
			file: base, sum: sum}
		if sum != "" {
			t.ep = epFileSum
		}
		return t, nil
	}
	return target{}, notFound("the path is neither <group>/<artifactId>/maven-metadata.xml nor " +
		"<group>/<artifactId>/<version>/<file>")
}

// versionDir reports a metadata parent segment that is a version directory: a SNAPSHOT version, or a segment
// that starts with a digit and is a valid version. Read as an artifactId, it would turn
// com/acme/lib/1.0-SNAPSHOT/maven-metadata.xml into the name com.acme.lib:1.0-SNAPSHOT, which no private
// namespace com.acme:* meets, and the path would go upstream. Maven reads version metadata only for SNAPSHOT
// versions, which mirror does not serve. The cost: the version list of an artifactId that starts with a digit is
// not served either; its files are.
func versionDir(seg string) bool {
	return isSnapshot(seg) || seg != "" && '0' <= seg[0] && seg[0] <= '9' && versionChars(seg)
}

// cutSum removes the extension of a checksum file from a file name and returns the algorithm.
func cutSum(file string) (string, string) {
	for _, alg := range sumAlgorithms {
		if base, ok := strings.CutSuffix(file, "."+alg); ok {
			return base, alg
		}
	}
	return file, ""
}

// snapshotTimestamp is VERSION_FILE_PATTERN of Artifact in maven-artifact: "<base>-<yyyyMMdd.HHmmss>-<build>".
var snapshotTimestamp = regexp.MustCompile(`^.*-[0-9]{8}\.[0-9]{6}-[0-9]+$`)

// isSnapshot reports a SNAPSHOT version as ArtifactUtils.isSnapshot of maven-artifact finds one: it ends with
// "SNAPSHOT" in any case, or it is a timestamped snapshot. mirror serves no snapshots: a snapshot version gets new
// files under the same name with every deploy, which a hash record that is never replaced would block, and its
// timestamp is set by the client that deploys it.
func isSnapshot(v string) bool {
	return strings.HasSuffix(strings.ToLower(v), "snapshot") || snapshotTimestamp.MatchString(v)
}

// checkFile checks the version and the file name of a file request: the name is
// <artifactId>-<version>[-<classifier>].<extension> (https://maven.apache.org/repository/layout.html), and a
// checksum file of a checksum file is refused.
func (a *Adapter) checkFile(t target) error {
	if !versionChars(t.version) {
		return notFound("the path holds no valid version")
	}
	if isSnapshot(t.version) {
		return notFound("mirror does not serve SNAPSHOT versions such as %s", t.version)
	}
	if k, err := a.versionKey(t.version); err != nil || k == "" {
		return notFound("the version %s is refused by the version rule of the policy", t.version)
	}
	if _, nested := cutSum(t.file); nested != "" {
		return notFound("a checksum file of a checksum file does not exist")
	}
	rest, ok := strings.CutPrefix(t.file, t.artifact+"-"+t.version)
	if !ok || !fileSuffix(rest) {
		return notFound("the file name is not %s-%s[-<classifier>].<extension>", t.artifact, t.version)
	}
	return nil
}

// fileSuffix checks what follows "<artifactId>-<version>" in a file name: "." and the extension, or "-", a
// classifier, ".", and the extension. The classifier ends at the first ".", so an extension can have parts.
func fileSuffix(rest string) bool {
	if c, ok := strings.CutPrefix(rest, "-"); ok {
		classifier, ext, found := strings.Cut(c, ".")
		return found && idChars(classifier, false) && extension(ext)
	}
	ext, ok := strings.CutPrefix(rest, ".")
	return ok && extension(ext)
}

func extension(ext string) bool {
	for _, part := range strings.Split(ext, ".") {
		if !idChars(part, false) {
			return false
		}
	}
	return true
}

// groupPath checks the parts of a groupId, as policy.NormalizeMaven does: ASCII letters, digits, "-", and "_".
func groupPath(g string) bool {
	for _, part := range strings.Split(g, "/") {
		if !idChars(part, false) {
			return false
		}
	}
	return true
}

// artifactID checks an artifactId: the characters of ID_REGEX of the Maven model validator, [A-Za-z0-9_.-], and no
// "." first, so it is never "." or "..".
func artifactID(s string) bool {
	return s != "" && s[0] != '.' && idChars(s, true)
}

// idChars reports a non-empty string of ASCII letters, digits, "-", and "_", and "." when dot is set, of at most
// maxSegment bytes.
func idChars(s string, dot bool) bool {
	if s == "" || len(s) > maxSegment {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isAlnum(c) && c != '-' && c != '_' && (c != '.' || !dot) {
			return false
		}
	}
	return true
}

// versionChars reports a version of ASCII letters, digits, ".", "-", "_", and "+", with a letter or digit first,
// of at most maxVersionLen bytes: the characters version.MavenKey takes.
func versionChars(v string) bool {
	if v == "" || len(v) > maxVersionLen || !isAlnum(v[0]) {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !isAlnum(c) && strings.IndexByte("._-+", c) < 0 {
			return false
		}
	}
	return true
}

func isAlnum(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
}

// reparse parses the path of a request that Parse returned. The adapter trusts no other field of it.
func (a *Adapter) reparse(req ecosystem.Request) (target, error) {
	t, pkg, err := a.parsePath(req.Path)
	if err != nil {
		return target{}, err
	}
	if pkg != req.Package || t.version != req.Version {
		return target{}, errors.New("maven: the request does not match its path")
	}
	return t, nil
}
