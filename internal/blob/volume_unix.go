// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build linux || darwin

package blob

import (
	"fmt"
	"syscall"
)

// statVolume reads statfs(2) of dir. Bavail counts the blocks that a process without root may write, which is what
// mirror may fill (https://man7.org/linux/man-pages/man2/statfs.2.html).
func statVolume(dir string) (Volume, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return Volume{}, fmt.Errorf("read the size of the storage volume: %w", err)
	}
	if st.Bsize <= 0 {
		return Volume{}, fmt.Errorf("read the size of the storage volume: block size %d", st.Bsize)
	}
	bs := uint64(st.Bsize)
	return Volume{Size: clampBytes(mulBlocks(st.Blocks, bs)), Free: clampBytes(mulBlocks(st.Bavail, bs))}, nil
}

// mulBlocks multiplies a block count with the block size and stops at the largest uint64 instead of wrapping.
func mulBlocks(blocks, size uint64) uint64 {
	if size != 0 && blocks > (1<<64-1)/size {
		return 1<<64 - 1
	}
	return blocks * size
}
