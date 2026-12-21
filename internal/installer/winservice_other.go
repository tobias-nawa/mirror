// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build !windows

package installer

import (
	"context"
	"io"
)

// RunAsService reports false: only Windows starts mirror serve through a service control protocol. systemd and
// launchd stop it with SIGTERM.
func RunAsService(func(context.Context, io.Writer) int, io.Writer) (int, bool) { return 0, false }
