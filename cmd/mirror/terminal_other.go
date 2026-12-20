// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build !linux && !darwin && !windows

package main

import "os"

// isTerminal reports no terminal on a system that mirror does not support: a command that would ask needs --yes.
func isTerminal(*os.File) bool { return false }
