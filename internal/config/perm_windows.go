// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

// openFlags is empty: Windows has no FIFO that an open could wait for.
const openFlags = 0

// The findings for a private file that fileperm refuses (docs/concepts/07-configuration.md, Secrets; decision 0025).
const (
	msgOpen = "an account other than the service account, SYSTEM, and Administrators has access to the file. " +
		"Remove the other entries from its access list and turn off inheritance."
	msgOwner = "the file belongs to another account. Give it to the service account, and run the check as that " +
		"account."
	msgUnchecked = "the owner or the access list of the file cannot be read. Name a file on a local file system."
)
