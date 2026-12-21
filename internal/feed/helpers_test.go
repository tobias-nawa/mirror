// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"fmt"
	"strings"
)

// baseFields are the members every test record needs.
const baseFields = `"id":"MAL-2025-1","modified":"2025-09-12T01:13:34Z"`

// rec builds a record from baseFields and extra members.
func rec(members ...string) []byte {
	return []byte("{" + strings.Join(append([]string{baseFields}, members...), ",") + "}")
}

// affected builds an affected member with one package and the given extra members of the element.
func affected(eco, name string, members ...string) string {
	pkg := fmt.Sprintf(`"package":{"ecosystem":%q,"name":%q}`, eco, name)
	return `"affected":[{` + strings.Join(append([]string{pkg}, members...), ",") + `}]`
}

// ranges builds a ranges member with one range of the given type and events, each written as "kind:version".
func ranges(typ string, events ...string) string {
	evs := make([]string, 0, len(events))
	for _, e := range events {
		kind, version, _ := strings.Cut(e, ":")
		evs = append(evs, fmt.Sprintf(`{%q:%q}`, kind, version))
	}
	repo := ""
	if typ == "GIT" {
		repo = `"repo":"https://example.org/repo.git",`
	}
	return fmt.Sprintf(`"ranges":[{"type":%q,%s"events":[%s]}]`, typ, repo, strings.Join(evs, ","))
}

// repeat joins n copies of item with commas.
func repeat(item string, n int) string {
	return strings.TrimSuffix(strings.Repeat(item+",", n), ",")
}

// retune changes the settings in force of f, as a reload does.
func (f *Feed) retune(edit func(*tuning)) {
	t := *f.tuned()
	edit(&t)
	f.tune.Store(&t)
}
