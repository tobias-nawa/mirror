// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// finding is one rule violation. line is 0 when the finding is about the whole file.
type finding struct {
	path string
	line int
	msg  string
}

func (f finding) String() string {
	if f.line > 0 {
		return fmt.Sprintf("%s:%d: %s", f.path, f.line, f.msg)
	}
	return fmt.Sprintf("%s: %s", f.path, f.msg)
}

// repo is the set of files the gates look at: everything git tracks plus new files that are not ignored.
type repo struct {
	root  string
	files []string          // slash-separated paths relative to root, sorted
	modes map[string]string // git index mode of tracked files, for example 100644 or 120000
	// privateWords is the path of the local private word list; empty means there is none.
	privateWords string
}

// loadRepo lists the files through git, so ignored files such as work/ never reach a gate.
func loadRepo(root string) (*repo, error) {
	r := &repo{root: root, modes: map[string]string{}}
	out, err := git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, p := range strings.Split(out, "\x00") {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		// A file deleted in the working tree is still in the index; skip it.
		if _, err := os.Lstat(filepath.Join(root, filepath.FromSlash(p))); err != nil {
			continue
		}
		r.files = append(r.files, p)
	}
	sort.Strings(r.files)
	staged, err := git(root, "ls-files", "-z", "--stage")
	if err != nil {
		return nil, err
	}
	for _, entry := range strings.Split(staged, "\x00") {
		meta, p, ok := strings.Cut(entry, "\t")
		if ok {
			r.modes[p] = strings.Fields(meta)[0]
		}
	}
	if r.privateWords, err = privateWordsPath(root); err != nil {
		return nil, err
	}
	return r, nil
}

func git(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}

func (r *repo) read(p string) ([]byte, error) {
	return os.ReadFile(filepath.Join(r.root, filepath.FromSlash(p)))
}

func (r *repo) has(p string) bool {
	i := sort.SearchStrings(r.files, p)
	return i < len(r.files) && r.files[i] == p
}

// hasDir reports whether any file lies below the directory p.
func (r *repo) hasDir(p string) bool {
	prefix := strings.TrimSuffix(p, "/") + "/"
	i := sort.SearchStrings(r.files, prefix)
	return i < len(r.files) && strings.HasPrefix(r.files[i], prefix)
}

// exempt names files that carry foreign or byte-exact content: license texts and test data.
func exempt(p string) bool {
	return p == "LICENSE" || p == "go.sum" || strings.HasPrefix(p, "LICENSES/") ||
		strings.Contains("/"+p, "/testdata/")
}

// isText treats a file with a NUL byte as binary.
func isText(data []byte) bool {
	return !bytes.Contains(data, []byte{0})
}

// textFiles calls fn for every text file that is not exempt.
func (r *repo) textFiles(fn func(p string, data []byte)) {
	for _, p := range r.files {
		if exempt(p) {
			continue
		}
		data, err := r.read(p)
		if err != nil || !isText(data) {
			continue
		}
		fn(p, data)
	}
}

// eachLine runs check on every line of every text file and collects the non-empty messages.
func (r *repo) eachLine(check func(p, line string) string) []finding {
	var out []finding
	r.textFiles(func(p string, data []byte) {
		for i, line := range strings.Split(string(data), "\n") {
			if msg := check(p, line); msg != "" {
				out = append(out, finding{p, i + 1, msg})
			}
		}
	})
	return out
}

func hasExt(p string, exts ...string) bool {
	e := strings.ToLower(path.Ext(p))
	for _, x := range exts {
		if e == x {
			return true
		}
	}
	return false
}

func isJustfile(p string) bool {
	b := strings.ToLower(path.Base(p))
	return b == "justfile" || b == ".justfile"
}
