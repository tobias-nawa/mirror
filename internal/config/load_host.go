// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"path/filepath"
	"strings"
	"unicode"
)

// maxGroupName bounds host.group. Group names on Linux are at most 32 bytes by default (useradd(8)), and a SID has
// at most 15 sub-authorities of 10 digits each, which stays well below it.
const maxGroupName = 256

// host reads the table [host] (docs/concepts/11-host-operation.md, Where it lives).
func (r tbl) host(dst *Host) {
	r.keys("socket_dir", "group", "service")
	if v, ok := r.str("socket_dir"); ok {
		switch {
		case !validPath(v):
			r.fail("socket_dir", "must be a path: not empty, at most 4096 bytes, without control characters.")
		case !filepath.IsAbs(v):
			// Every command reads the same file from its own working directory; a relative path would name
			// another folder for each of them.
			r.fail("socket_dir", "must be an absolute path, so that mirror serve and every command find the same "+
				"folder. Write the full path, such as \"/run/mirror\".")
		default:
			dst.SocketDir = filepath.Clean(v)
		}
	}
	if v, ok := r.str("group"); ok {
		if v == "" || len(v) > maxGroupName || strings.TrimSpace(v) != v || strings.IndexFunc(v, unicode.IsControl) >= 0 {
			r.fail("group", "must be the name, the number, or the SID of a group of the operating system: 1 to %d "+
				"bytes, without control characters or spaces at either end.", maxGroupName)
		} else {
			dst.Group = v
		}
	}
	if v, ok := r.str("service"); ok {
		if !validServiceName(v) {
			r.fail("service", "must be the name of the Windows service: 1 to 64 letters, digits, and \"-\".")
		} else {
			dst.Service = v
		}
	}
}

func validServiceName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// Folder returns the socket folder and whether the file sets it. Not set, it is DefaultSocketDir below the working
// directory, which a command trusts under a narrower rule (docs/concepts/11-host-operation.md, Which socket the
// client trusts).
func (h Host) Folder() (dir string, configured bool) {
	if h.SocketDir != "" {
		return h.SocketDir, true
	}
	return filepath.FromSlash(DefaultSocketDir), false
}
