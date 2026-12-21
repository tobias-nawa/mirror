// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"path/filepath"
	"testing"
)

func TestVolume(t *testing.T) {
	s, _ := newStore(t)
	v, err := s.Volume()
	if err != nil || v.Size <= 0 || v.Free < 0 || v.Free > v.Size {
		t.Errorf("Volume = %+v, %v", v, err)
	}
	if _, err := statVolume(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing folder has a volume")
	}
}

func TestClampBytes(t *testing.T) {
	if clampBytes(1<<64-1) != 1<<63-1 || clampBytes(5) != 5 {
		t.Error("clampBytes")
	}
}
