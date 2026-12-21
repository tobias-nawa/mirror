// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"errors"
	"regexp"
	"time"
)

// ociName is the repository name grammar of the OCI distribution specification ("Pulling manifests"): lower-case
// path components joined by "/", each of letters and digits with ".", "_", "__", or a run of "-" between them.
var ociName = regexp.MustCompile(`^[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*)*$`)

// maxOCIName bounds a repository name. The specification notes that many clients cap the host, the port, and the
// name together at 255 characters.
const maxOCIName = 255

var errOCIName = errors.New("an OCI repository name holds lower-case path components of letters and digits, " +
	"joined by \"/\" and separated inside by \".\", \"_\", \"__\", or \"-\", at most 255 characters")

// NormalizeOCI keeps a repository name as it is and refuses one the specification does not allow. The name is
// case-sensitive in the grammar, which allows only lower case, so there is nothing to fold.
func NormalizeOCI(name string) (string, error) {
	if len(name) > maxOCIName || !ociName.MatchString(name) {
		return "", errOCIName
	}
	return name, nil
}

// TagExempt reports whether an exemption on the tag of the OCI repository pkg is in force at now. It accepts a
// move of the tag before the end of its cooldown (decision 0081). It is false for every type but OCI.
func (p *Policy) TagExempt(pkg, tag string, now time.Time) bool {
	return p.kind == TypeOCI && p.exempt(pkg, tag, now)
}
