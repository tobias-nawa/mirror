// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"sync"
	"testing"
)

// TestCommonPasswordsPin fails when the embedded list changes without a new pin and a new decision record.
func TestCommonPasswordsPin(t *testing.T) {
	sum := sha256.Sum256([]byte(commonPasswords))
	if got := hex.EncodeToString(sum[:]); got != commonListSHA256 {
		t.Fatalf("common-passwords.txt has SHA-256 %s, the pin is %s: a changed list needs a new decision record",
			got, commonListSHA256)
	}
}

// TestCommonPasswordsFormat checks the form that the binary search relies on.
func TestCommonPasswordsFormat(t *testing.T) {
	if !strings.HasSuffix(commonPasswords, "\n") {
		t.Fatal("the list does not end in LF")
	}
	lines := strings.Split(strings.TrimSuffix(commonPasswords, "\n"), "\n")
	if len(lines) < 100000 {
		t.Fatalf("the list has %d entries", len(lines))
	}
	prev := ""
	for i, line := range lines {
		if len(line) < minPasswordFloor || len(line) > maxPassword {
			t.Fatalf("line %d has %d characters", i+1, len(line))
		}
		for j := range len(line) {
			if c := line[j]; c < ' ' || c > '~' || (c >= 'A' && c <= 'Z') {
				t.Fatalf("line %d: byte 0x%02x is not lowercase printable ASCII", i+1, c)
			}
		}
		if line <= prev {
			t.Fatalf("line %d is not after line %d in byte order", i+1, i)
		}
		prev = line
	}
}

func TestInSortedLines(t *testing.T) {
	const data = "bbb\nddd\nfff\nhhh\n"
	for _, c := range []struct {
		data, key string
		want      bool
	}{
		{data, "bbb", true},
		{data, "ddd", true},
		{data, "fff", true},
		{data, "hhh", true},
		{data, "aaa", false},
		{data, "ccc", false},
		{data, "zzz", false},
		{data, "dd", false},
		{data, "dddd", false},
		{data, "", false},
		{data, "ddd\nfff", false},
		{"", "aaa", false},
		{"one\n", "one", true},
		{"one\ntwo", "two", true},
		{"one\ntwo", "tw", false},
	} {
		if got := inSortedLines(c.data, c.key); got != c.want {
			t.Errorf("inSortedLines(%q, %q) = %v, want %v", c.data, c.key, got, c.want)
		}
	}
}

// TestEveryEntryIsFound runs the search for each entry of the list, and for each entry with one more character.
func TestEveryEntryIsFound(t *testing.T) {
	for _, line := range strings.Split(strings.TrimSuffix(commonPasswords, "\n"), "\n") {
		if !isCommonPassword(line) {
			t.Fatalf("entry %q is not found", line)
		}
		if isCommonPassword(line + "\x7f") {
			t.Fatalf("entry %q with one more character is found", line)
		}
	}
}

func TestCheckPasswordRefusesCommonPasswords(t *testing.T) {
	for _, pw := range []string{
		"qwertyuiop12345",
		"QWERTYUIOP12345",
		"1Q2w3E4r5T6y7U8i",
		"Manchester United",
		"I LOVE MY FAMILY",
	} {
		err := checkPassword(pw, "alice.wonderland", 15)
		if !errors.Is(err, ErrPasswordRule) || !strings.Contains(err.Error(), "common and leaked passwords") {
			t.Errorf("%q: %v, want the common password rule", pw, err)
			continue
		}
		if strings.Contains(strings.ToLower(err.Error()), strings.ToLower(pw)) {
			t.Errorf("%q: the error names the entry", pw)
		}
	}
	for _, pw := range []string{strongPassword, "plum-kettle-916", "qwertyuiop12345 and more"} {
		if err := checkPassword(pw, "alice.wonderland", 15); err != nil {
			t.Errorf("%q: %v, want accepted", pw, err)
		}
	}
}

// TestUserNameRuleWholePassword follows docs/concepts/05-roles-and-auth.md: the whole password is compared with the
// user name, in any case; a password that only holds the name passes this rule.
func TestUserNameRuleWholePassword(t *testing.T) {
	const name = "build-server-07"
	for _, c := range []struct {
		pw string
		ok bool
	}{
		{"build-server-07", false},
		{"Build-Server-07", false},
		{"build-server-07 plum kettle", true},
	} {
		err := checkPassword(c.pw, name, 15)
		if (err == nil) != c.ok {
			t.Errorf("%q: %v, want ok %v", c.pw, err, c.ok)
		}
		if err != nil && !strings.Contains(err.Error(), "the user name") {
			t.Errorf("%q: %v, want the user name rule", c.pw, err)
		}
	}
}

var (
	sortedEntriesOnce sync.Once
	sortedEntries     []string
)

// FuzzIsCommonPassword compares the search in place with a search over the split list.
func FuzzIsCommonPassword(f *testing.F) {
	f.Add("qwertyuiop12345")
	f.Add("QWERTYUIOP12345")
	f.Add(strongPassword)
	f.Add("")
	f.Add("\n")
	f.Add("qwertyuiop12345\nqwertyuiop12345")
	f.Add("\u212a" + "qwertyuiop1234")
	f.Fuzz(func(t *testing.T, pw string) {
		sortedEntriesOnce.Do(func() {
			sortedEntries = strings.Split(strings.TrimSuffix(commonPasswords, "\n"), "\n")
		})
		key := strings.ToLower(pw)
		i := sort.SearchStrings(sortedEntries, key)
		want := i < len(sortedEntries) && sortedEntries[i] == key
		if got := isCommonPassword(pw); got != want {
			t.Fatalf("isCommonPassword(%q) = %v, want %v", pw, got, want)
		}
	})
}
