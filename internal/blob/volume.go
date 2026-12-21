// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

// Volume is the size of the file system that holds the storage folder and the bytes on it that mirror may still
// write, as getStorage shows them (docs/concepts/09-storage-and-cache.md).
type Volume struct {
	Size, Free int64
}

// Volume returns the size and the free bytes of the file system of the storage folder. statVolume differs per
// operating system.
func (s *Store) Volume() (Volume, error) {
	return statVolume(s.root.Name())
}

// clampBytes turns a count of the operating system into an int64; a count beyond its range is the largest int64.
func clampBytes(n uint64) int64 {
	const most = 1<<63 - 1
	if n > most {
		return most
	}
	return int64(n)
}
