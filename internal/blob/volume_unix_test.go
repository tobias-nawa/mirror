// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build linux || darwin

package blob

import "testing"

func TestMulBlocks(t *testing.T) {
	if mulBlocks(1<<62, 8) != 1<<64-1 || mulBlocks(3, 4) != 12 || mulBlocks(3, 0) != 0 {
		t.Error("mulBlocks")
	}
}
