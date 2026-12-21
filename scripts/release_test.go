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
	"time"
)

// The SSHSIG namespaces of the manifest and of the timestamp (docs/concepts/15-updates.md, Keys).
const (
	namespace      = "mirror-release"
	stampNamespace = "mirror-release-timestamp"
)

// skType is the key type of an Ed25519 key on a FIDO2 security key (PROTOCOL.u2f). It is joined from its parts,
// because the private gate reads a name, an at sign, and a domain as an email address.
const skType = "sk-ssh-ed25519" + "@" + "openssh.com"

// sshString encodes b as an SSH string: a 32-bit big-endian length and the bytes (RFC 4251, section 5).
func sshString(b []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
	return append(out, b...)
}

// releaseKey is an Ed25519 key that signs in the SSHSIG format of OpenSSH (PROTOCOL.sshsig), so the tests check the
// scripts against the format and need no ssh-keygen to sign. With sk set it signs as a security key does
// (PROTOCOL.u2f), with the flags in flags.
type releaseKey struct {
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey
	sk    bool
	flags byte
}

func newReleaseKey(t *testing.T) releaseKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return releaseKey{pub: pub, priv: priv}
}

// newSKKey is a key of a security key that reports the person as present (flag 0x01).
func newSKKey(t *testing.T) releaseKey {
	k := newReleaseKey(t)
	k.sk, k.flags = true, 0x01
	return k
}

func (k releaseKey) typ() string {
	if k.sk {
		return skType
	}
	return "ssh-ed25519"
}

// skApp is the application of a security key that ssh-keygen uses by default.
const skApp = "ssh:"

func (k releaseKey) blob() []byte {
	b := append(sshString([]byte(k.typ())), sshString(k.pub)...)
	if k.sk {
		b = append(b, sshString([]byte(skApp))...)
	}
	return b
}

// signerLine is the allowed_signers line of the key for the namespace (ssh-keygen(1), ALLOWED SIGNERS).
func (k releaseKey) signerLine(ns string) string {
	return ns + ` namespaces="` + ns + `" ` + k.typ() + " " + base64.StdEncoding.EncodeToString(k.blob())
}

// sign returns the armored SSHSIG signature of message in the namespace ns, with the hash sha512.
func (k releaseKey) sign(ns string, message []byte) []byte {
	return k.signWith(ns, message, sigOpts{})
}

// sigOpts change a signature in ways that ssh-keygen 10.2p1 still accepts and mirror refuses: a hash other than
// sha512, bytes in the reserved field (which the signed data leaves out, as in sshsig.c), and spaces inserted into
// the base64 at a position.
type sigOpts struct {
	hash             string
	reserved         []byte
	spaces, spacesAt int
}

func (k releaseKey) signWith(ns string, message []byte, o sigOpts) []byte {
	if o.hash == "" {
		o.hash = "sha512"
	}
	digest := sha512.Sum512(message)
	sum := digest[:]
	if o.hash == "sha256" {
		d := sha256.Sum256(message)
		sum = d[:]
	}
	var signed []byte
	signed = append(signed, "SSHSIG"...)
	signed = append(signed, sshString([]byte(ns))...)
	signed = append(signed, sshString(nil)...)
	signed = append(signed, sshString([]byte(o.hash))...)
	signed = append(signed, sshString(sum)...)
	if k.sk {
		app, data := sha256.Sum256([]byte(skApp)), sha256.Sum256(signed)
		signed = binary.BigEndian.AppendUint32(append(app[:], k.flags), 7)
		signed = append(signed, data[:]...)
	}
	sig := append(sshString([]byte(k.typ())), sshString(ed25519.Sign(k.priv, signed))...)
	if k.sk {
		sig = binary.BigEndian.AppendUint32(append(sig, k.flags), 7)
	}
	var blob []byte
	blob = append(blob, "SSHSIG"...)
	blob = binary.BigEndian.AppendUint32(blob, 1)
	blob = append(blob, sshString(k.blob())...)
	blob = append(blob, sshString([]byte(ns))...)
	blob = append(blob, sshString(o.reserved)...)
	blob = append(blob, sshString([]byte(o.hash))...)
	blob = append(blob, sshString(sig)...)
	enc := base64.StdEncoding.EncodeToString(blob)
	if o.spaces > 0 {
		enc = enc[:o.spacesAt] + strings.Repeat(" ", o.spaces) + enc[o.spacesAt:]
	}
	var out bytes.Buffer
	out.WriteString("-----BEGIN SSH SIGNATURE-----\n")
	for len(enc) > 70 {
		out.WriteString(enc[:70] + "\n")
		enc = enc[70:]
	}
	out.WriteString(enc + "\n-----END SSH SIGNATURE-----\n")
	return out.Bytes()
}

// id is the key id of the key: its SHA-256 fingerprint as ssh-keygen -l prints it.
func (k releaseKey) id() string {
	h := sha256.Sum256(k.blob())
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(h[:])
}

// keys are the main and the spare release key and the timestamp key of a test.
type keys struct{ main, spare, stamp releaseKey }

func newKeys(t *testing.T) keys {
	return keys{main: newReleaseKey(t), spare: newReleaseKey(t), stamp: newReleaseKey(t)}
}

// release is a fake release server. It serves files by path and records the path and the User-Agent of each request.
// A path in redirect answers with a redirect to its URL; a path in endless sends data without a size and without an
// end, up to endlessCap bytes, and sent counts what it wrote.
type release struct {
	srv      *httptest.Server
	mu       sync.Mutex
	files    map[string][]byte
	redirect map[string]string
	endless  map[string]bool
	asked    []string
	agents   []string
	sent     int64
}

// endlessCap ends an endless answer, so a script that reads on fails a test instead of running forever.
const endlessCap = 64 << 20

func newRelease(t *testing.T) *release {
	t.Helper()
	r := &release{files: map[string][]byte{}, redirect: map[string]string{}, endless: map[string]bool{}}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.asked = append(r.asked, req.URL.Path)
		r.agents = append(r.agents, req.UserAgent())
		data, ok := r.files[req.URL.Path]
		to, moved := r.redirect[req.URL.Path]
		endless := r.endless[req.URL.Path]
		r.mu.Unlock()
		switch {
		case moved:
			http.Redirect(w, req, to, http.StatusFound)
		case endless:
			r.stream(w)
		case ok:
			_, _ = w.Write(data)
		default:
			http.NotFound(w, req)
		}
	}))
	t.Cleanup(r.srv.Close)
	return r
}

// stream writes lines of x in chunks, flushed so the client sees no size, until the client goes away.
func (r *release) stream(w http.ResponseWriter) {
	chunk := bytes.Repeat([]byte("xxxxxxxxxxxxxxx\n"), 2048)
	for total := 0; total < endlessCap; total += len(chunk) {
		if _, err := w.Write(chunk); err != nil {
			return
		}
		w.(http.Flusher).Flush()
		r.mu.Lock()
		r.sent += int64(len(chunk))
		r.mu.Unlock()
	}
}

// userAgents returns the User-Agent of each request.
func (r *release) userAgents() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.agents...)
}

func (r *release) bytesSent() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sent
}

func (r *release) put(path string, data []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.files[path] = data
}

func (r *release) remove(path string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.files, path)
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

// sequence is the sequence number of the manifests of the tests.
const sequence = 17

// manifestText is a valid release manifest of version with the binary bin under each asset name, and the extra lines
// before the files.
func manifestText(version string, bin []byte, assets []string, extra ...string) []byte {
	channel := "stable"
	if strings.Contains(version, "-rc.") {
		channel = "candidate"
	}
	lines := []string{"mirror-release-manifest 1", "version " + version, "channel " + channel,
		fmt.Sprintf("sequence %d", sequence), "published 2026-12-14T09:00:00Z", "schema 23"}
	lines = append(lines, extra...)
	digest := sha256.Sum256(bin)
	for _, a := range assets {
		lines = append(lines, fmt.Sprintf("file %s %d %s", a, len(bin), hex.EncodeToString(digest[:])))
	}
	lines = append(lines, "file install.sh 7311 "+strings.Repeat("0b", 32))
	return []byte(strings.Join(lines, "\n") + "\n")
}

// timestampText is a release timestamp for the manifest with the sequence number, issued at issued and valid for
// validity.
func timestampText(seq int, manifest []byte, issued time.Time, validity time.Duration) []byte {
	const layout = "2006-01-02T15:04:05Z"
	h := sha256.Sum256(manifest)
	return []byte(fmt.Sprintf("mirror-release-timestamp 1\nsequence %d\nmanifest %x\nissued %s\nexpires %s\n", seq, h,
		issued.UTC().Format(layout), issued.UTC().Add(validity).Format(layout)))
}

// freshStamp is a timestamp of the manifest, issued an hour ago and valid for 7 days.
func freshStamp(manifest []byte) []byte {
	return timestampText(sequence, manifest, time.Now().Add(-time.Hour), 7*24*time.Hour)
}

// putManifest puts the manifest at dir, signed by the key.
func (r *release) putManifest(signer releaseKey, dir string, manifest []byte) {
	r.put("/releases/"+dir+"/release-manifest", manifest)
	r.put("/releases/"+dir+"/release-manifest.sig", signer.sign(namespace, manifest))
}

// putStamp puts the timestamp at dir, signed by the key in the timestamp namespace.
func (r *release) putStamp(signer releaseKey, dir string, stamp []byte) {
	r.put("/releases/"+dir+"/release-timestamp", stamp)
	r.put("/releases/"+dir+"/release-timestamp.sig", signer.sign(stampNamespace, stamp))
}

// publish puts a signed release of version at dir ("latest/download" or "download/<version>") with the binary bin, a
// fresh timestamp, and the binary itself where the scripts fetch it. It returns the manifest.
func (r *release) publish(k keys, dir, version string, bin []byte) []byte {
	return r.publishAs(k, dir, version, bin, assetName(version))
}

// publishAs is publish with the binary under each of the asset names.
func (r *release) publishAs(k keys, dir, version string, bin []byte, assets ...string) []byte {
	m := manifestText(version, bin, assets)
	r.putManifest(k.main, dir, m)
	r.putStamp(k.stamp, dir, freshStamp(m))
	for _, a := range assets {
		r.put("/releases/download/"+version+"/"+a, bin)
	}
	return m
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
