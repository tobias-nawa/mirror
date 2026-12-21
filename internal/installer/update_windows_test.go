// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// sleepEnv makes TestHelperSleep wait, so the copy of the test program that runs it is a running program.
const sleepEnv = "MIRROR_TEST_SLEEP"

func TestHelperSleep(t *testing.T) {
	if os.Getenv(sleepEnv) == "" {
		t.Skip("only as a running program of TestWindowsSwapRunningProgram")
	}
	time.Sleep(time.Minute)
}

func copyProgram(t *testing.T, src, dst string, extra []byte) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(out, in)
	if err == nil {
		// Bytes after the end of the image do not change what Windows loads; they tell the two copies apart.
		_, err = out.Write(extra)
	}
	if err := errors.Join(err, out.Close()); err != nil {
		t.Fatal(err)
	}
}

// TestWindowsSwapRunningProgram checks the swap of docs/concepts/15-updates.md on Windows: the running program is
// renamed aside, the new program takes its name and starts, and the way back moves the old one back. It also
// renames the program that runs the test, as mirror update renames itself.
func TestWindowsSwapRunningProgram(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bin, next, prev := filepath.Join(dir, "mirror.exe"), filepath.Join(dir, "mirror.new.exe"),
		filepath.Join(dir, "mirror.previous.exe")
	copyProgram(t, self, bin, []byte("old"))
	copyProgram(t, self, next, []byte("new"))
	running := exec.Command(bin, "-test.run=^TestHelperSleep$")
	running.Env = append(os.Environ(), sleepEnv+"=1")
	if err := running.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = running.Process.Kill(); _ = running.Wait() })
	if err := os.Rename(next, bin); err == nil {
		t.Fatal("Windows replaced a running program; the swap would not need to move it aside")
	}
	h := &OSHost{}
	if err := h.Move(Step{Kind: Swap, Path: bin, Src: next, Aside: prev}); err != nil {
		t.Fatalf("swap of a running program: %v", err)
	}
	if !endsWith(t, bin, "new") || !endsWith(t, prev, "old") {
		t.Error("the programs are not in their places")
	}
	if out, err := exec.Command(bin, "-test.run=^$").CombinedOutput(); err != nil {
		t.Fatalf("the new program does not start: %v %s", err, out)
	}
	_ = running.Process.Kill()
	_ = running.Wait()
	if err := h.Move(Step{Kind: SwapBack, Path: bin, Src: prev}); err != nil {
		t.Fatalf("the way back: %v", err)
	}
	if !endsWith(t, bin, "old") {
		t.Error("the old program is not back")
	}
	aside := self + ".previous"
	if err := os.Rename(self, aside); err != nil {
		t.Fatalf("rename of the program that runs the command: %v", err)
	}
	if err := os.Rename(aside, self); err != nil {
		t.Fatal(err)
	}
}

func endsWith(t *testing.T, p, tail string) bool {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.HasSuffix(b, []byte(tail))
}
