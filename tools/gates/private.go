// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

var privatePatterns = []struct {
	re  *regexp.Regexp
	msg string
}{
	{regexp.MustCompile(`/home/[a-z_][a-z0-9_-]*`), "home path: write ~ or <repo>"},
	{regexp.MustCompile(`/Users/[A-Za-z]`), "home path: write ~ or <repo>"},
	{regexp.MustCompile(`[A-Za-z]:\\Users\\`), "home path: write ~ or <repo>"},
	{regexp.MustCompile(`\b(10\.\d{1,3}|192\.168|172\.(1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b`), "private IP address"},
	{regexp.MustCompile(`session_[0-9A-Za-z]{8,}`), "session id"},
	{regexp.MustCompile(`claude\.ai/code`), "session link"},
}

var emailRE = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}`)

// allowedEmail lists addresses that are not personal data: the git remote user and documentation domains.
func allowedEmail(addr string) bool {
	addr = strings.ToLower(addr)
	for _, suffix := range []string{"@github.com", "@users.noreply.github.com", "@example.com", "@example.org", "@example.net"} {
		if strings.HasSuffix(addr, suffix) {
			return true
		}
	}
	return false
}

// privateWordsFile holds the private names that only the contributor knows, such as the host names of their own
// network. It is local to a clone and ignored by git, so CI never has one.
const privateWordsFile = ".private-words"

// minPrivateWord keeps a list from matching nearly every line: one or two letters are part of most words.
const minPrivateWord = 3

type privateWord struct {
	line  int // line in the list file, the only way a finding points at the word
	lower string
}

// privateWords is the parsed list. A finding names the line of the list, never the word, because gate output ends
// up in CI logs and terminals that others see.
type privateWords struct {
	words    []privateWord
	problems []finding
}

// privateWordsPath returns the list of the clone in dir. It lies in the main working tree, which every linked
// worktree of the clone shares, so a worktree checks the same words as the main checkout.
func privateWordsPath(dir string) (string, error) {
	out, err := git(dir, "rev-parse", "--path-format=absolute", "--show-toplevel", "--git-common-dir")
	if err != nil {
		return "", err
	}
	lines := strings.Split(strings.TrimRight(out, "\r\n"), "\n")
	if len(lines) != 2 {
		return "", fmt.Errorf("git rev-parse printed %d lines, want 2", len(lines))
	}
	root, common := strings.TrimSpace(lines[0]), strings.TrimSpace(lines[1])
	if filepath.Base(common) == ".git" {
		root = filepath.Dir(common)
	}
	return filepath.Join(root, privateWordsFile), nil
}

// loadPrivateWords reads the list at path. A missing file is an empty list. A file that cannot be read or holds a
// word that is too short is a finding, so the gate fails instead of checking less than the contributor expects.
func loadPrivateWords(path string) privateWords {
	var w privateWords
	if path == "" {
		return w
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return w
	}
	if err != nil {
		// The path error names the full path, which is a home path; keep only the cause.
		var pe *fs.PathError
		if errors.As(err, &pe) {
			err = pe.Err
		}
		w.problems = append(w.problems, finding{privateWordsFile, 0, "cannot read the private word list: " + err.Error()})
		return w
	}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case utf8.RuneCountInString(line) < minPrivateWord:
			w.problems = append(w.problems, finding{privateWordsFile, i + 1,
				fmt.Sprintf("a private word needs at least %d characters: make it longer or delete the line", minPrivateWord)})
		default:
			w.words = append(w.words, privateWord{i + 1, strings.ToLower(line)})
		}
	}
	return w
}

// match returns the list line of the first word that text contains, ignoring case, or 0.
func (w privateWords) match(text string) int {
	if len(w.words) == 0 {
		return 0
	}
	text = strings.ToLower(text)
	for _, word := range w.words {
		if strings.Contains(text, word.lower) {
			return word.line
		}
	}
	return 0
}

func privateWordMsg(line int) string {
	return fmt.Sprintf("contains the private word on line %d of %s", line, privateWordsFile)
}

// titleHits checks a pull request title, which becomes the subject of the squash commit.
func (w privateWords) titleHits(title string) []string {
	if n := w.match(title); n > 0 {
		return []string{"title " + privateWordMsg(n)}
	}
	return nil
}

// lineHits checks a pull request text line by line, so a finding can point at the line without quoting it.
func (w privateWords) lineHits(text string) []string {
	var out []string
	for i, line := range strings.Split(text, "\n") {
		if n := w.match(line); n > 0 {
			out = append(out, fmt.Sprintf("line %d %s", i+1, privateWordMsg(n)))
		}
	}
	return out
}

// problemText returns the list problems in the form of the commit checks.
func (w privateWords) problemText() []string {
	var out []string
	for _, f := range w.problems {
		out = append(out, f.String())
	}
	return out
}

// gatePrivate keeps machine and personal data out of a public repository.
func gatePrivate(r *repo) []finding {
	words := loadPrivateWords(r.privateWords)
	out := append([]finding(nil), words.problems...)
	if r.has(privateWordsFile) {
		// The list itself would be published: it is the one file that must never be committed.
		out = append(out, finding{privateWordsFile, 0, "the private word list is not ignored by git: add it to .gitignore"})
	}
	return append(out, r.eachLine(func(p, line string) string {
		if p == privateWordsFile {
			return ""
		}
		for _, pat := range privatePatterns {
			if pat.re.MatchString(line) {
				return pat.msg
			}
		}
		for _, addr := range emailRE.FindAllString(line, -1) {
			if !allowedEmail(addr) {
				return "email address"
			}
		}
		if n := words.match(line); n > 0 {
			return privateWordMsg(n)
		}
		return ""
	})...)
}
