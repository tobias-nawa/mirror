// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package release

import (
	"cmp"
	"fmt"
	"strconv"
	"strings"
)

// maxVersionPart bounds each number of a version, so a comparison never overflows.
const maxVersionPart = 999_999_999

// tag is a version of mirror: v<major>.<minor>.<patch>, with -rc.<n> for a release candidate.
type tag struct {
	parts [3]uint64
	rc    uint64 // 0 for a release
}

// parseVersion reads a tag of a release. Numbers have no leading zero; a candidate number starts at 1.
func parseVersion(v string) (tag, error) {
	bad := fmt.Errorf("version %q is not of the form v<major>.<minor>.<patch> with an optional -rc.<n>", printable(v))
	rest, ok := strings.CutPrefix(v, "v")
	if !ok {
		return tag{}, bad
	}
	var t tag
	main, rc, isRC := strings.Cut(rest, "-rc.")
	nums := strings.Split(main, ".")
	if len(nums) != 3 {
		return tag{}, bad
	}
	for i, n := range nums {
		x, ok := versionNumber(n)
		if !ok {
			return tag{}, bad
		}
		t.parts[i] = x
	}
	if isRC {
		x, ok := versionNumber(rc)
		if !ok || x == 0 {
			return tag{}, bad
		}
		t.rc = x
	}
	return t, nil
}

func versionNumber(s string) (uint64, bool) {
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil && s == strconv.FormatUint(n, 10) && n <= maxVersionPart
}

// compare orders two tags; a release candidate comes before the release of the same numbers.
func (t tag) compare(o tag) int {
	for i := range t.parts {
		if c := cmp.Compare(t.parts[i], o.parts[i]); c != 0 {
			return c
		}
	}
	switch {
	case t.rc == o.rc:
		return 0
	case t.rc == 0:
		return 1
	case o.rc == 0:
		return -1
	}
	return cmp.Compare(t.rc, o.rc)
}

// CompareVersions orders two tags of releases of mirror.
func CompareVersions(a, b string) (int, error) {
	ta, err := parseVersion(a)
	if err != nil {
		return 0, err
	}
	tb, err := parseVersion(b)
	if err != nil {
		return 0, err
	}
	return ta.compare(tb), nil
}
