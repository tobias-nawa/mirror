// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build !(linux || darwin || windows)

package blob

import (
	"fmt"
	"runtime"
)

// statVolume is not built for this system: getStorage then reports that the volume cannot be read.
func statVolume(string) (Volume, error) {
	return Volume{}, fmt.Errorf("read the size of the storage volume: not built for %s", runtime.GOOS)
}
