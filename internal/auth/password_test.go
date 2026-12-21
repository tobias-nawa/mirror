// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"bytes"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"testing/iotest"
)

// TestDefaultParams checks the values of decision 0024 and that a hash with them names them.
func TestDefaultParams(t *testing.T) {
	t.Parallel()
	want := HashParams{Memory: 19456, Time: 2, Threads: 1, SaltLen: 16, KeyLen: 32}
	if defaultParams != want {
		t.Fatalf("defaultParams = %+v, want %+v", defaultParams, want)
	}
	h, err := hashPassword(rand.Reader, strongPassword, defaultParams)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Errorf("hash %q does not name its values", h)
	}
	ok, rehash, err := verifyPassword(h, strongPassword, defaultParams, defaultParams)
	if !ok || rehash || err != nil {
		t.Errorf("verify = %v, %v, %v", ok, rehash, err)
	}
}

// TestHashKnownValue checks the encoding against a fixed salt, so a change of the format is seen.
func TestHashKnownValue(t *testing.T) {
	t.Parallel()
	salt := bytes.NewReader(bytes.Repeat([]byte{1}, 16))
	h, err := hashPassword(salt, "password", fastParams)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(h, "$")
	if len(parts) != 6 || parts[3] != "m=64,t=1,p=1" || parts[4] != "AQEBAQEBAQEBAQEBAQEBAQ" || len(parts[5]) != 43 {
		t.Errorf("hash = %q", h)
	}
}

func TestVerifyPassword(t *testing.T) {
	t.Parallel()
	h, err := hashPassword(rand.Reader, strongPassword, fastParams)
	if err != nil {
		t.Fatal(err)
	}
	stronger := fastParams
	stronger.Time = 2
	for _, c := range []struct {
		name       string
		pw         string
		want       HashParams
		ok, rehash bool
	}{
		{"right", strongPassword, fastParams, true, false},
		{"wrong", strongPassword + "x", fastParams, false, false},
		{"prefix", strongPassword[:20], fastParams, false, false},
		{"empty", "", fastParams, false, false},
		{"right with new values", strongPassword, stronger, true, true},
		{"wrong with new values", "nope", stronger, false, false},
	} {
		ok, rehash, err := verifyPassword(h, c.pw, c.want, fastParams)
		if ok != c.ok || rehash != c.rehash || err != nil {
			t.Errorf("%s: %v, %v, %v; want %v, %v", c.name, ok, rehash, err, c.ok, c.rehash)
		}
	}
}

func TestDecodeHashRefuses(t *testing.T) {
	t.Parallel()
	good := "$argon2id$v=19$m=64,t=1,p=1$AQEBAQEBAQEBAQEBAQEBAQ$" + strings.Repeat("A", 43)
	if _, err := decodeHash(good); err != nil {
		t.Fatalf("good hash: %v", err)
	}
	for _, bad := range []string{
		"",
		"plain",
		strings.Replace(good, "argon2id", "argon2i", 1),
		strings.Replace(good, "v=19", "v=16", 1),
		strings.Replace(good, "m=64,t=1,p=1", "m=64,t=1", 1),
		strings.Replace(good, "m=64,t=1,p=1", "t=1,m=64,p=1", 1),
		strings.Replace(good, "m=64", "m=0", 1),
		strings.Replace(good, "m=64", "m=064", 1),
		strings.Replace(good, "m=64", "m=+64", 1),
		strings.Replace(good, "m=64", "m=262145", 1),
		strings.Replace(good, "t=1", "t=17", 1),
		strings.Replace(good, "p=1", "p=17", 1),
		strings.Replace(good, "p=1", "p=256", 1),
		strings.Replace(good, "p=1", "p=9", 1),
		strings.Replace(good, "m=64", "m=99999999999", 1),
		strings.Replace(good, "AQEBAQEBAQEBAQEBAQEBAQ", "AQEB", 1),
		strings.Replace(good, "AQEBAQEBAQEBAQEBAQEBAQ", "AQEBAQEBAQEBAQEBAQEBAQ==", 1),
		strings.Replace(good, "AQEBAQEBAQEBAQEBAQEBAQ", strings.Repeat("A", 90), 1),
		good[:len(good)-30],
		good[:len(good)-23],
		good + "$",
		strings.Replace(good, "$argon2id", "x$argon2id", 1),
	} {
		if _, err := decodeHash(bad); !errors.Is(err, errHashFormat) {
			t.Errorf("decodeHash(%q) = %v, want errHashFormat", bad, err)
		}
		if ok, _, err := verifyPassword(bad, "x", fastParams, fastParams); ok || err == nil {
			t.Errorf("verifyPassword(%q) = %v, %v", bad, ok, err)
		}
	}
}

func TestHashPasswordRefuses(t *testing.T) {
	t.Parallel()
	for _, p := range []HashParams{
		{Memory: 64, Time: 0, Threads: 1, SaltLen: 16, KeyLen: 32},
		{Memory: 7, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32},
		{Memory: 64, Time: 1, Threads: 0, SaltLen: 16, KeyLen: 32},
		{Memory: 64, Time: 1, Threads: 1, SaltLen: 8, KeyLen: 32},
		{Memory: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 65},
		{Memory: 1<<20 + 1, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32},
	} {
		if _, err := hashPassword(rand.Reader, "x", p); err == nil {
			t.Errorf("hashPassword with %+v passed", p)
		}
	}
	if _, err := hashPassword(iotest.ErrReader(errors.New("no entropy")), "x", fastParams); err == nil {
		t.Error("hashPassword without random bytes passed")
	}
}

func TestCheckPassword(t *testing.T) {
	t.Parallel()
	// Non-ASCII input is built from escapes (docs/contribute/testing.md).
	umlaut := "\u00e4"
	for _, c := range []struct {
		name, pw string
		ok       bool
	}{
		{"15 characters", "plum-kettle-916", true},
		{"14 characters", "plum-kettle-91", false},
		{"15 code points in more bytes", strings.Repeat(umlaut, 15), true},
		{"14 code points in 28 bytes", strings.Repeat(umlaut, 14), false},
		{"128 characters", strings.Repeat("plum-kettle-", 10) + "91827364", true},
		{"129 characters", strings.Repeat("plum-kettle-", 10) + "918273645", false},
		{"spaces and symbols", "  a b c !@#$%^&*() ", true},
		{"invalid UTF-8", strings.Repeat("a", 15) + "\xff", false},
		{"control character", strings.Repeat("a", 15) + "\x00", false},
		{"tab", strings.Repeat("a", 15) + "\t", false},
		{"user name", "alice.wonderland", false},
		{"user name in other case", "ALICE.WONDERLAND", false},
	} {
		err := checkPassword(c.pw, "alice.wonderland", 15)
		if (err == nil) != c.ok || (err != nil && !errors.Is(err, ErrPasswordRule)) {
			t.Errorf("%s: %v, want ok %v", c.name, err, c.ok)
		}
		if err != nil && strings.Contains(err.Error(), c.pw) {
			t.Errorf("%s: the error holds the password", c.name)
		}
	}
	if err := checkPassword(strings.Repeat("a", 19), "x", 20); err == nil {
		t.Error("a higher minimum is not applied")
	}
}

func TestCheckName(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		ok   bool
	}{
		{"alice", true},
		{"ci-runner-1", true},
		{"a.b_c@example.org", true},
		{strings.Repeat("a", 64), true},
		{strings.Repeat("a", 65), false},
		{"", false},
		{"two words", false},
		{"semi;colon", false},
		{"line\nbreak", false},
		{"colon:x", false},
		{"\u00e4", false},
		{"mirror_pull_x", false},
		{"ci-MIRROR_API_1", false},
		{"mirror_pull", true},
	} {
		if err := checkName("user", c.name); (err == nil) != c.ok {
			t.Errorf("checkName(%q) = %v, want ok %v", c.name, err, c.ok)
		}
	}
}

func FuzzDecodeHash(f *testing.F) {
	f.Add("$argon2id$v=19$m=64,t=1,p=1$AQEBAQEBAQEBAQEBAQEBAQ$" + strings.Repeat("A", 43))
	f.Add("$argon2id$v=19$m=19456,t=2,p=1$$")
	f.Add("$$$$$")
	f.Fuzz(func(t *testing.T, s string) {
		h, err := decodeHash(s)
		if err != nil {
			return
		}
		if h.p.Memory > maxMemory || h.p.Time > maxTime || h.p.Threads > maxThreads || len(h.key) > maxKey ||
			len(h.salt) > maxSalt || h.p.Memory < 8*uint32(h.p.Threads) {
			t.Fatalf("decodeHash(%q) accepted values out of bounds: %+v", s, h.p)
		}
	})
}

// TestStoredHashBounds checks the bounds of a stored hash: a hash below the values of decision 0024 is a damaged
// record and never a match, and the upper bounds are 256 MiB, 16 iterations, 16 threads, and a 64-byte key.
func TestStoredHashBounds(t *testing.T) {
	t.Parallel()
	salt := bytes.NewReader(bytes.Repeat([]byte{1}, 64))
	for _, weaker := range []HashParams{
		{Memory: 19*1024 - 1, Time: 2, Threads: 1, SaltLen: 16, KeyLen: 32},
		{Memory: 19 * 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32},
		{Memory: 19 * 1024, Time: 2, Threads: 1, SaltLen: 16, KeyLen: 31},
	} {
		h, err := hashPassword(salt, strongPassword, weaker)
		if err != nil {
			t.Fatal(err)
		}
		ok, _, err := verifyPassword(h, strongPassword, defaultParams, defaultParams)
		if ok || !errors.Is(err, errHashWeak) {
			t.Errorf("%+v: %v, %v; want errHashWeak", weaker, ok, err)
		}
	}
	key := b64.EncodeToString(make([]byte, 64))
	salt16 := b64.EncodeToString(make([]byte, 16))
	if _, err := decodeHash("$argon2id$v=19$m=262144,t=16,p=16$" + salt16 + "$" + key); err != nil {
		t.Errorf("the upper bounds: %v", err)
	}
	for _, p := range []string{"m=262145,t=16,p=16", "m=262144,t=17,p=16", "m=262144,t=16,p=17"} {
		if _, err := decodeHash("$argon2id$v=19$" + p + "$" + salt16 + "$" + key); !errors.Is(err, errHashFormat) {
			t.Errorf("%s: %v, want errHashFormat", p, err)
		}
	}
}
