// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package npm

// moveTags repairs "dist-tags" for the listed versions. A tag that points to a listed version stays. A tag that
// points to another version moves to the highest listed version below it, by semver precedence; a pre-release
// is a candidate only when the old target is one. A tag with no candidate is removed. When "latest" is missing
// then, it points to the highest listed release, if there is one.
//
// npm installs the version of "latest" for a bare name and takes "latest" for a range when it fits; without a
// usable "latest" it takes the highest version in the range, by semver precedence and without pre-releases
// (npm-pick-manifest 11.0.3, lib/index.js). Moving down from the old target keeps a tag on its release line:
// "latest" does not jump to a newer major version that the publisher did not tag, and a backport published after
// the newest release does not become "latest". Publish times are not used, because a publisher sets the order of
// the lines.
func moveTags(tags []member, listed map[string]semver) []member {
	var out []member
	hasLatest := false
	for _, t := range tags {
		target, _ := str(t.value)
		if _, ok := listed[target]; !ok {
			var found bool
			if target, found = below(target, listed); !found {
				continue
			}
		}
		out = append(out, member{t.key, quote(target)})
		hasLatest = hasLatest || t.key == "latest"
	}
	if !hasLatest {
		if v, ok := highest(listed, func(sv semver) bool { return !sv.prerelease() }); ok {
			out = append(out, member{"latest", quote(v)})
		}
	}
	return out
}

// below returns the highest listed version below target. Pre-releases count only when target is one.
func below(target string, listed map[string]semver) (string, bool) {
	tv, ok := parseVersion(target)
	if !ok {
		return "", false
	}
	return highest(listed, func(sv semver) bool {
		return compare(sv, tv) < 0 && (tv.prerelease() || !sv.prerelease())
	})
}

// highest returns the highest listed version for which ok is true. Equal precedence cannot occur: listed versions
// are canonical and have no build metadata.
func highest(listed map[string]semver, ok func(semver) bool) (string, bool) {
	best, bestSV, found := "", semver{}, false
	for v, sv := range listed {
		if ok(sv) && (!found || compare(sv, bestSV) > 0) {
			best, bestSV, found = v, sv, true
		}
	}
	return best, found
}
