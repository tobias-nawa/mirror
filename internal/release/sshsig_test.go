// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package release

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestParseSignatureRefuses(t *testing.T) {
	k := newKey(t, false)
	sk := newKey(t, true)
	msg := []byte("text\n")
	good := k.sign(NamespaceRelease, msg)
	blob, err := decodeArmor(good)
	if err != nil {
		t.Fatal(err)
	}
	// raw builds an armor around a blob of fields.
	raw := func(fields ...[]byte) []byte {
		b := []byte(magic)
		b = binary.BigEndian.AppendUint32(b, sigVersion)
		for _, f := range fields {
			b = putString(b, f)
		}
		return armor(b)
	}
	sigField := putString(putString(nil, []byte(typeEd25519)), make([]byte, 64))
	// row changes the first base64 line of the good signature; the decoder of encoding/base64 skips CR and LF.
	row := func(change func(string) string) []byte {
		rows := strings.Split(string(good), "\n")
		rows[1] = change(rows[1])
		return []byte(strings.Join(rows, "\n"))
	}
	for name, data := range map[string][]byte{
		"empty":          nil,
		"no end line":    []byte(armorBegin + "\nAAAA\n"),
		"no body":        []byte(armorBegin + "\n" + armorEnd + "\n"),
		"empty row":      bytes.Replace(good, []byte("\n"), []byte("\n\n"), 1),
		"long row":       []byte(armorBegin + "\n" + strings.Repeat("A", 80) + "\n" + armorEnd + "\n"),
		"not base64":     []byte(armorBegin + "\n!!!!\n" + armorEnd + "\n"),
		"bad length":     []byte(armorBegin + "\nAAAAA\n" + armorEnd + "\n"),
		"CR in a row":    row(func(r string) string { return r + "\r" }),
		"CR inside":      row(func(r string) string { return r[:4] + "\r" + r[4:] }),
		"space in a row": row(func(r string) string { return r[:4] + " " + r[4:] }),
		"too large":      append(bytes.Repeat([]byte("A"), MaxSignature), good...),
		"wrong magic":    k.signParts(sigParts{namespace: NamespaceRelease, magic: "SSHSIX"}, msg),
		"version 2":      k.signParts(sigParts{namespace: NamespaceRelease, version: 2}, msg),
		"reserved":       k.signParts(sigParts{namespace: NamespaceRelease, reserved: "x"}, msg),
		"sha256":         k.signParts(sigParts{namespace: NamespaceRelease, hash: "sha256"}, msg),
		"trailing bytes": k.signParts(sigParts{namespace: NamespaceRelease, trailing: []byte{0}}, msg),
		"type mismatch":  k.signParts(sigParts{namespace: NamespaceRelease, sigType: typeSKEd25519}, msg),
		"sk type on ed":  sk.signParts(sigParts{namespace: NamespaceRelease, sigType: typeEd25519}, msg),
		"short":          armor(blob[:len(blob)-10]),
		"long length":    armor(append(blob[:10:10], 0xff, 0xff, 0xff, 0xff)),
		"rsa key": raw(putString(putString(nil, []byte("ssh-rsa")), make([]byte, 32)), nil, nil, []byte("sha512"),
			sigField),
		"short key": raw(putString(putString(nil, []byte(typeEd25519)), make([]byte, 31)), nil, nil,
			[]byte("sha512"), sigField),
		"tiny": armor([]byte("SSH")),
		"sig extra bytes": raw(putString(putString(nil, []byte(typeEd25519)), make([]byte, 32)), nil, nil,
			[]byte("sha512"), append(bytes.Clone(sigField), 1)),
		"key extra bytes": raw(append(putString(putString(nil, []byte(typeEd25519)), make([]byte, 32)), 1), nil,
			nil, []byte("sha512"), sigField),
		"short sig": raw(putString(putString(nil, []byte(typeEd25519)), make([]byte, 32)), nil, nil, []byte("sha512"),
			putString(putString(nil, []byte(typeEd25519)), make([]byte, 63))),
	} {
		if _, err := parseSignature(data); err == nil {
			t.Errorf("%s: passed", name)
		}
	}
	if _, err := parseSignature(good); err != nil {
		t.Errorf("good: %v", err)
	}
	// The last line end may be missing.
	if _, err := parseSignature(bytes.TrimSuffix(good, []byte("\n"))); err != nil {
		t.Errorf("without the last line end: %v", err)
	}
}

func TestKeyID(t *testing.T) {
	id := KeyID([]byte("key"))
	if !strings.HasPrefix(id, "SHA256:") || len(id) != len("SHA256:")+43 || !isKeyID(id) {
		t.Errorf("key id %q", id)
	}
	if isKeyID("SHA256:"+base64.RawStdEncoding.EncodeToString([]byte("short"))) || isKeyID("MD5:x") {
		t.Error("isKeyID passed a wrong id")
	}
}

func TestPrintable(t *testing.T) {
	if printable("sha256") != "sha256" || printable("a b") == "a b" || printable(strings.Repeat("a", 65)) ==
		strings.Repeat("a", 65) {
		t.Error("printable")
	}
}

func TestCheckFile(t *testing.T) {
	m, err := parseManifest(manifestText("v0.4.2", 17))
	if err != nil {
		t.Fatal(err)
	}
	res := Result{manifest: m}
	name := BinaryName("v0.4.2", "linux", "amd64")
	if err := res.CheckFile(name, strings.NewReader("program")); err != nil {
		t.Error(err)
	}
	for in, want := range map[string]string{"progra": "has 6 bytes", "program!": "more than the 7 bytes",
		"PROGRAM": "SHA-256"} {
		if err := res.CheckFile(name, strings.NewReader(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", in, err, want)
		}
	}
	if err := res.CheckFile("other", strings.NewReader("program")); err == nil {
		t.Error("a file the manifest does not list")
	}
	failing := errors.New("read failed")
	if err := res.CheckFile(name, errReader{failing}); !errors.Is(err, failing) {
		t.Errorf("read error: %v", err)
	}
	// A Result that Check did not make holds no manifest and passes no file.
	if err := (Result{}).CheckFile(name, strings.NewReader("program")); err == nil {
		t.Error("a file passed without a checked manifest")
	}
	if BinaryName("v1.0.0", "windows", "arm64") != "mirror_v1.0.0_windows_arm64.exe" {
		t.Error("BinaryName")
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func TestRules(t *testing.T) {
	m, err := parseManifest(manifestText("v0.4.2", 17))
	if err != nil {
		t.Fatal(err)
	}
	res := Result{manifest: m}
	if ok, err := res.Newer("v0.4.1"); !ok || err != nil {
		t.Errorf("Newer: %v %v", ok, err)
	}
	if ok, err := res.Newer("v0.4.2"); ok || err != nil {
		t.Errorf("Newer of the same: %v %v", ok, err)
	}
	if _, err := res.Newer("dev"); err == nil {
		t.Error("Newer than dev")
	}
	if got := res.Offered(72 * time.Hour); !got.Equal(published.Add(72 * time.Hour)) {
		t.Errorf("Offered %v", got)
	}
	if err := res.CheckSchema(23, false); err != nil {
		t.Error(err)
	}
	if err := res.CheckSchema(24, false); !errors.Is(err, errSchema) {
		t.Errorf("older schema: %v", err)
	}
	if err := res.CheckSchema(24, true); err != nil {
		t.Errorf("older schema with a restore: %v", err)
	}
}
