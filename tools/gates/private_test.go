// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The words are made up; a test that leaks one through the gate output fails in TestPrivateWordsStayHidden.
const testWordList = "# private names\n\nZorblax\n  quuxhost-7  \n"

var testWords = []string{"zorblax", "quuxhost-7"}

// wordsFile writes a list outside the repository folder, as the main working tree of a linked worktree would.
func wordsFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), privateWordsFile)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPrivateWords(t *testing.T) {
	short := "# ok\nfine-word\nab\n"
	tests := []struct {
		name  string
		list  string // "" means no list file
		files map[string]string
		want  string
	}{
		{"hit", testWordList, map[string]string{"a.md": "ssh to ZORBLAX.lan\n"}, "a.md:1: contains the private word on line 3 of .private-words"},
		{"hit with spaces trimmed", testWordList, map[string]string{"a.md": "x\nquuxhost-7\n"}, "a.md:2: contains the private word on line 4"},
		{"clean tree", testWordList, map[string]string{"a.md": "a host name, a quux, a blax\n"}, ""},
		{"missing file", "", map[string]string{"a.md": "zorblax\n"}, ""},
		{"comments and blank lines are not words", "#\n\n   \n# zo\n", map[string]string{"a.md": "# zo\n"}, ""},
		{"short word", short, map[string]string{"a.md": "ab fine\n"}, ".private-words:3: a private word needs at least 3 characters"},
		{"list is tracked", testWordList, map[string]string{privateWordsFile: testWordList}, "the private word list is not ignored by git"},
		{"test data is skipped", testWordList, map[string]string{"x/testdata/a.txt": "zorblax\n"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := tempRepo(t, tt.files)
			r.privateWords = filepath.Join(t.TempDir(), privateWordsFile)
			if tt.list != "" {
				r.privateWords = wordsFile(t, tt.list)
			}
			expect(t, gatePrivate(r), tt.want)
		})
	}
}

func TestPrivateWordsListUnreadable(t *testing.T) {
	r := tempRepo(t, map[string]string{"a.md": "text\n"})
	r.privateWords = t.TempDir() // a folder cannot be read as a file on any system
	got := joined(gatePrivate(r))
	if !strings.Contains(got, ".private-words: cannot read the private word list") {
		t.Errorf("want a read error, got:\n%s", got)
	}
	if strings.Contains(got, r.privateWords) {
		t.Errorf("the finding names the full path: %s", got)
	}
}

func TestPrivateWordsInCommitMessages(t *testing.T) {
	words := loadPrivateWords(wordsFile(t, testWordList))
	tests := []struct{ name, msg, want string }{
		{"hit", "docs: add x\n\nTested on zorBLAX.\n", "contains the private word on line 3"},
		{"clean", "docs: add x\n\nTested on a laptop.\n", ""},
		{"git comment", "docs: add x\n# zorblax\n", ""},
	}
	for _, tt := range tests {
		problemsContain(t, tt.name, checkCommitMessage(tt.msg, words), tt.want)
	}
}

// TestPrivateWordsStayHidden checks every byte the gate writes, findings and list problems alike.
func TestPrivateWordsStayHidden(t *testing.T) {
	r := tempRepo(t, map[string]string{"a.md": "zorblax\nQuuxHost-7\n"})
	r.privateWords = wordsFile(t, testWordList+"xy\n")
	var stdout, stderr bytes.Buffer
	if got := runGates(r, "private", &stdout, &stderr); got != exitFail {
		t.Fatalf("runGates = %d, want %d", got, exitFail)
	}
	msgs := checkCommitMessage("fix: zorblax and quuxhost-7\n", loadPrivateWords(r.privateWords))
	out := stdout.String() + stderr.String() + strings.Join(msgs, "\n")
	if strings.Count(out, "contains the private word") != 3 || !strings.Contains(out, "at least 3 characters") {
		t.Fatalf("want three hits and the short word, got:\n%s", out)
	}
	assertNoWord(t, out, append(testWords, "xy"))
}

func assertNoWord(t *testing.T, out string, words []string) {
	t.Helper()
	lower := strings.ToLower(out)
	for _, w := range words {
		if strings.Contains(lower, w) {
			t.Errorf("the output names the word %q:\n%s", w, out)
		}
	}
}

// gitRepo makes a clone with one commit whose file and message hold a private word, the list in its root, and a
// linked worktree. It returns the main working tree and the worktree.
func gitRepo(t *testing.T) (mainTree, worktree string) {
	t.Helper()
	empty := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	mainTree, worktree = t.TempDir(), filepath.Join(t.TempDir(), "wt")
	files := map[string]string{".gitignore": "/" + privateWordsFile + "\n", privateWordsFile: testWordList, "a.md": "zorblax\n"}
	for p, content := range files {
		if err := os.WriteFile(filepath.Join(mainTree, p), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	id := []string{"-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false"}
	for _, args := range [][]string{
		{"init", "-q"}, {"add", "."}, append(id, "commit", "-q", "-m", "docs: add zorblax"),
		{"worktree", "add", "-q", worktree},
	} {
		if _, err := git(mainTree, args...); err != nil {
			t.Fatal(err)
		}
	}
	return mainTree, worktree
}

func TestPrivateWordsInAClone(t *testing.T) {
	mainTree, worktree := gitRepo(t)
	for _, dir := range []string{mainTree, worktree} {
		r, err := loadRepo(dir)
		if err != nil {
			t.Fatal(err)
		}
		want, _ := os.Stat(filepath.Join(mainTree, privateWordsFile))
		if got, err := os.Stat(r.privateWords); err != nil || !os.SameFile(got, want) {
			t.Errorf("%s: the list is %q, want the one in the main working tree", dir, r.privateWords)
		}
		expect(t, gatePrivate(r), "a.md:1: contains the private word on line 3")
		problemsContain(t, "commits", checkCommits(r, "HEAD"), ": contains the private word on line 3")
	}
	dir := t.TempDir()
	msg, body := filepath.Join(dir, "COMMIT_EDITMSG"), filepath.Join(dir, "body.md")
	if err := os.WriteFile(msg, []byte("docs: add zorblax\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	text := "Change type: none\nAI use: none\n\nTested on QUUXHOST-7.\n"
	if err := os.WriteFile(body, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PR_TITLE", "docs: add x")
	t.Chdir(worktree)
	tests := []struct {
		args []string
		want string
	}{
		{[]string{"commit-msg", msg}, "contains the private word on line 3"},
		{[]string{"pr-title", "docs: add zorblax"}, "[pr-title] title contains the private word on line 3"},
		{[]string{"pr-text", body}, "[pr-text] line 4 contains the private word on line 4"},
	}
	for _, tt := range tests {
		var stdout, stderr bytes.Buffer
		if got := run(tt.args, &stdout, &stderr); got != exitFail {
			t.Errorf("%s = %d, want %d; output:\n%s", tt.args[0], got, exitFail, stderr.String())
		}
		out := stdout.String() + stderr.String()
		problemsContain(t, tt.args[0], []string{out}, tt.want)
		assertNoWord(t, out, testWords)
	}
}

// TestPrivateWordsCleanPullRequest runs the pull request checks in a clone with a list and a clean text.
func TestPrivateWordsCleanPullRequest(t *testing.T) {
	_, worktree := gitRepo(t)
	body := filepath.Join(t.TempDir(), "body.md")
	if err := os.WriteFile(body, []byte("Change type: none\nAI use: none\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PR_TITLE", "docs: add x")
	t.Chdir(worktree)
	for _, args := range [][]string{{"pr-title", "docs: add x"}, {"pr-text", body}} {
		var stdout, stderr bytes.Buffer
		if got := run(args, &stdout, &stderr); got != exitOK {
			t.Errorf("%s = %d, want %d; output:\n%s", args[0], got, exitOK, stderr.String())
		}
	}
}

func TestPrivateWordsPathOutsideGit(t *testing.T) {
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(t.TempDir()))
	if _, err := privateWordsPath(t.TempDir()); err == nil {
		t.Error("want an error outside a git checkout")
	}
}
