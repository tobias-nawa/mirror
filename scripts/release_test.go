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
	return r.publishAs(key, dir, version, bin, assetName(version))
}

// publishAs is publish with the binary under each of the asset names.
func (r *release) publishAs(key releaseKey, dir, version string, bin []byte, assets ...string) []byte {
	digest := sha256.Sum256(bin)
	sum := hex.EncodeToString(digest[:])
	var sums []byte
	for _, a := range assets {
		sums = fmt.Appendf(sums, "%s  %s\n", sum, a)
		r.put("/releases/download/"+version+"/"+a, bin)
	}
	sums = fmt.Appendf(sums, "%s  mirror_%s_plan9_386\n", strings.Repeat("0", 64), version)
	r.put("/releases/"+dir+"/SHA256SUMS", sums)
	r.put("/releases/"+dir+"/SHA256SUMS.sig", key.sign(sums))
	return sums
}

// fakeMirror builds a program that stands in for mirror. It appends its arguments to the file that FAKE_MIRROR_LOG
// names and prints a plan. It also notes what a test checks about how the script ran it: any bytes it could read on
// standard input (to <log>.stdin), and on Windows the access list of its folder (to <log>.acl). It exits with the code
// in FAKE_MIRROR_EXIT, if set.
func fakeMirror(t *testing.T) []byte {
	t.Helper()
	return buildProgram(t, `package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

func main() {
	log := os.Getenv("FAKE_MIRROR_LOG")
	f, err := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		os.Exit(3)
	}
	fmt.Fprintln(f, strings.Join(os.Args[1:], " "))
	f.Close()
	if runtime.GOOS == "windows" {
		self, _ := os.Executable()
		out, _ := exec.Command("icacls", filepath.Dir(self)).CombinedOutput()
		os.WriteFile(log+".acl", out, 0o600)
	} else if n, _ := io.Copy(io.Discard, os.Stdin); n > 0 {
		os.WriteFile(log+".stdin", []byte(strconv.FormatInt(n, 10)), 0o600)
	}
	fmt.Println("fake plan: nothing real")
	if code, err := strconv.Atoi(os.Getenv("FAKE_MIRROR_EXIT")); err == nil {
		os.Exit(code)
	}
}
`)
}

// buildProgram builds the Go program src for the system that runs the test and returns the binary.
func buildProgram(t *testing.T, src string) []byte {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "fake.bin")
	cmd := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-o", out, "main.go")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GO111MODULE=off", "GOFLAGS=")
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build a fake program: %v\n%s", err, msg)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
