// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package release

import (
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// sshKeygen runs ssh-keygen with a home folder in the test folder, so it never writes to the home folder of the
// person. The test is skipped where ssh-keygen is missing or knows no -Y.
func sshKeygen(t *testing.T, dir string, args ...string) string {
	t.Helper()
	path, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen is not installed")
	}
	cmd := exec.Command(path, args...)
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "PATH=" + os.Getenv("PATH")}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// TestSSHKeygen checks a signature of ssh-keygen -Y sign with Check, and a signature of the test with
// ssh-keygen -Y verify, so the two sides read the same format.
func TestSSHKeygen(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "release")
	sshKeygen(t, dir, "-q", "-t", "ed25519", "-N", "", "-C", "release", "-f", key)
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(pub))
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		t.Fatal(err)
	}
	m := manifestText("v0.4.2", 17)
	manifest := filepath.Join(dir, "release-manifest")
	if err := os.WriteFile(manifest, m, 0o600); err != nil {
		t.Fatal(err)
	}
	sshKeygen(t, dir, "-Y", "sign", "-f", key, "-n", NamespaceRelease, manifest)
	sig, err := os.ReadFile(manifest + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	keys := keyring{release: [][]byte{blob}}
	res, err := check(keys, Input{Manifest: m, ManifestSig: sig}, State{}, Request{Version: "v0.4.2", Now: now})
	if err != nil {
		t.Fatalf("a signature of ssh-keygen: %v", err)
	}
	// The key id is the fingerprint that ssh-keygen -l prints.
	if fp := sshKeygen(t, dir, "-l", "-f", key+".pub"); !strings.Contains(fp, res.Signer) {
		t.Errorf("key id %s, ssh-keygen -l: %s", res.Signer, fp)
	}
	if _, err := check(keys, Input{Manifest: append(m, 'x'), ManifestSig: sig}, State{},
		Request{Version: "v0.4.2", Now: now}); err == nil {
		t.Error("a changed manifest passed")
	}

	// The other way: a signature of the test, checked by ssh-keygen against an allowed_signers line.
	k := newKey(t, false)
	line := "mirror-release namespaces=\"" + NamespaceRelease + "\" " + typeEd25519 + " " +
		base64.StdEncoding.EncodeToString(k.blob) + "\n"
	signers := filepath.Join(dir, "allowed_signers")
	ours := filepath.Join(dir, "ours.sig")
	if err := os.WriteFile(signers, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ours, k.sign(NamespaceRelease, m), 0o600); err != nil {
		t.Fatal(err)
	}
	verify := exec.Command("ssh-keygen", "-Y", "verify", "-f", signers, "-I", "mirror-release", "-n",
		NamespaceRelease, "-s", ours)
	verify.Dir, verify.Env = dir, []string{"HOME=" + dir, "PATH=" + os.Getenv("PATH")}
	verify.Stdin = strings.NewReader(string(m))
	if out, err := verify.CombinedOutput(); err != nil {
		t.Errorf("ssh-keygen refuses a signature of the test: %v: %s", err, out)
	}
}
