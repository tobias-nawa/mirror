// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package scripts

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// namespace is the SSHSIG namespace of release signatures (docs/decisions/0080-install-scripts-check-a-signed-sha256sums.md).
const namespace = "mirror-release"

// sshString encodes b as an SSH string: a 32-bit big-endian length and the bytes (RFC 4251, section 5).
func sshString(b []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
	return append(out, b...)
}

// releaseKey is an Ed25519 key that signs SHA256SUMS in the SSHSIG format of OpenSSH (PROTOCOL.sshsig), so the tests
// check the scripts against the format and need no ssh-keygen to sign.
type releaseKey struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newReleaseKey(t *testing.T) releaseKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return releaseKey{pub: pub, priv: priv}
}

func (k releaseKey) blob() []byte {
	return append(sshString([]byte("ssh-ed25519")), sshString(k.pub)...)
}

// signerLine is the allowed_signers line of the key (ssh-keygen(1), ALLOWED SIGNERS).
func (k releaseKey) signerLine() string {
	return `mirror-release namespaces="mirror-release" ssh-ed25519 ` + base64.StdEncoding.EncodeToString(k.blob())
}

// sign returns the armored SSHSIG signature of message with the hash sha512.
func (k releaseKey) sign(message []byte) []byte {
	digest := sha512.Sum512(message)
	var signed []byte
	signed = append(signed, "SSHSIG"...)
	signed = append(signed, sshString([]byte(namespace))...)
	signed = append(signed, sshString(nil)...)
	signed = append(signed, sshString([]byte("sha512"))...)
	signed = append(signed, sshString(digest[:])...)
	sig := append(sshString([]byte("ssh-ed25519")), sshString(ed25519.Sign(k.priv, signed))...)
	var blob []byte
	blob = append(blob, "SSHSIG"...)
	blob = binary.BigEndian.AppendUint32(blob, 1)
	blob = append(blob, sshString(k.blob())...)
	blob = append(blob, sshString([]byte(namespace))...)
	blob = append(blob, sshString(nil)...)
	blob = append(blob, sshString([]byte("sha512"))...)
	blob = append(blob, sshString(sig)...)
	enc := base64.StdEncoding.EncodeToString(blob)
	var out bytes.Buffer
	out.WriteString("-----BEGIN SSH SIGNATURE-----\n")
	for len(enc) > 70 {
		out.WriteString(enc[:70] + "\n")
		enc = enc[70:]
	}
	out.WriteString(enc + "\n-----END SSH SIGNATURE-----\n")
	return out.Bytes()
}

// release is a fake release server. It serves files by path and records each path asked for.
type release struct {
	srv   *httptest.Server
	mu    sync.Mutex
	files map[string][]byte
	asked []string
}

func newRelease(t *testing.T) *release {
	t.Helper()
	r := &release{files: map[string][]byte{}}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.asked = append(r.asked, req.URL.Path)
		data, ok := r.files[req.URL.Path]
		r.mu.Unlock()
		if !ok {
			http.NotFound(w, req)
			return
		}
		_, _ = w.Write(data)
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *release) put(path string, data []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.files[path] = data
}

func (r *release) requests() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.asked...)
}

// assetName is the name of the binary of version for the system that runs the test.
func assetName(version string) string {
	name := fmt.Sprintf("mirror_%s_%s_%s", version, runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

// publish puts a signed release of version at dir ("latest/download" or "download/<version>") with the binary
// bin, and the binary itself where the scripts fetch it.
func (r *release) publish(key releaseKey, dir, version string, bin []byte) []byte {
	sum := sha256.Sum256(bin)
	sums := []byte(fmt.Sprintf("%s  %s\n%s  mirror_%s_plan9_386\n", hex.EncodeToString(sum[:]), assetName(version),
		strings.Repeat("0", 64), version))
	r.put("/releases/"+dir+"/SHA256SUMS", sums)
	r.put("/releases/"+dir+"/SHA256SUMS.sig", key.sign(sums))
	r.put("/releases/download/"+version+"/"+assetName(version), bin)
	return sums
}

// fakeMirror builds a program that stands in for mirror: it appends its arguments to the file that FAKE_MIRROR_LOG
// names and prints a plan.
func fakeMirror(t *testing.T) []byte {
	t.Helper()
	dir := t.TempDir()
	src := `package main

import (
	"fmt"
	"os"
	"strings"
)

func main() {
	f, err := os.OpenFile(os.Getenv("FAKE_MIRROR_LOG"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		os.Exit(3)
	}
	fmt.Fprintln(f, strings.Join(os.Args[1:], " "))
	f.Close()
	fmt.Println("fake plan: nothing real")
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "fake.bin")
	cmd := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-o", out, "main.go")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GO111MODULE=off", "GOFLAGS=")
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build the fake mirror: %v\n%s", err, msg)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
