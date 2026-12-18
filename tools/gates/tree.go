// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// maxDirFiles is how many files a source directory may hold. Like the file limit, it is what a reader lists and takes
// in at once. A directory that grows past it is split by role, never by number.
const maxDirFiles = 60

// sourceRoots are the directories the limit applies to. Documentation folders such as docs/decisions grow by design.
var sourceRoots = []string{"cmd/", "internal/", "tools/", "scripts/", "api/"}

// docsFolders are the folders under docs/. The repository holds code and documentation (AGENTS.md, "What goes into
// the repository"); a new kind of page needs a folder the maintainer added here, so research notes and plans do not
// arrive as a new folder.
const docsFolders = "concepts screens decisions contribute maintain use"

// gateTree keeps the tree portable: no symlinks (git checks them out as text files on Windows without developer
// mode) and no two paths that differ only in case (they collide on Windows and macOS).
func gateTree(r *repo) []finding {
	var out []finding
	lower := map[string]string{}
	for _, p := range r.files {
		if parts := strings.Split(p, "/"); len(parts) > 2 && parts[0] == "docs" && !oneOf(docsFolders, parts[1]) {
			out = append(out, finding{p, 0, "docs/" + parts[1] + "/ is not one of the documentation folders (" + docsFolders +
				"): research notes, plans, and working notes stay in work/"})
		}
		if r.modes[p] == "120000" || isSymlink(r.root, p) {
			out = append(out, finding{p, 0, "symlink: copy the file instead"})
		}
		key := strings.ToLower(p)
		if other, ok := lower[key]; ok {
			out = append(out, finding{p, 0, "differs only in case from " + other})
		}
		lower[key] = p
	}
	return out
}

func isSymlink(root, p string) bool {
	info, err := os.Lstat(filepath.Join(root, filepath.FromSlash(p)))
	return err == nil && info.Mode()&os.ModeSymlink != 0
}

// gateDirSize limits the files that lie directly in one source directory. Subdirectories do not count.
func gateDirSize(r *repo) []finding {
	counts := map[string]int{}
	for _, p := range r.files {
		if exempt(p) {
			continue
		}
		for _, root := range sourceRoots {
			if strings.HasPrefix(p, root) {
				counts[path.Dir(p)]++
			}
		}
	}
	var out []finding
	for dir, n := range counts {
		if n > maxDirFiles {
			out = append(out, finding{dir, 0, fmt.Sprintf("%d files, limit %d: split the directory by role", n, maxDirFiles)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out
}
