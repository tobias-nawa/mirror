// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostcall

// CallConfigReload is the call of `mirror config reload` (docs/concepts/07-configuration.md, Reload).
const CallConfigReload = "config.reload"

// ConfigReloadArgs are the arguments of CallConfigReload.
type ConfigReloadArgs struct {
	// File is the config file of the command, absolute and with symbolic links resolved. The server refuses the
	// call when it was started with another file.
	File string `json:"file"`
	// Check asks whether a reload would work, and changes nothing.
	Check bool `json:"check"`
	// Stops are the lines of ConfigReloadHead.Stops that the operator confirmed. A reload that stops serving
	// something runs only confirmed and only when this list has each line that it stops.
	Stops []string `json:"stops,omitempty"`
}

// ConfigReloadHead is the first item of CallConfigReload. One ConfigChange item follows for each key it counts.
type ConfigReloadHead struct {
	// File is the config file of the running mirror, absolute and with symbolic links resolved.
	File string `json:"file"`
	// Keys counts the items after this one: the keys that changed, or that would change; with the error code
	// CodeRestartNeeded, the keys that need a restart.
	Keys int `json:"keys"`
	// Warnings are the warnings of the file, such as a package name outside ASCII.
	Warnings []string `json:"warnings,omitempty"`
	// Stops names what the reload stops serving, one line each: a port that closes or moves, a web UI or an API
	// that turns off, a mirror or a package type that goes, the end of the sessions of local accounts.
	Stops []string `json:"stops,omitempty"`
}

// ConfigChange is one key of CallConfigReload with its value in force and its value in the file, as
// `mirror config show` prints them. A value is never a secret.
type ConfigChange struct {
	Key string `json:"key"`
	Old string `json:"old"`
	New string `json:"new"`
}
