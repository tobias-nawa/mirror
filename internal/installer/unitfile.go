// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"encoding/xml"
	"strings"
)

// Hardening lists the sandbox settings of the system unit with the reason for each, from systemd.exec(5)
// (https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html). mirror serve needs the network, its
// one data folder, its socket folder, and reads of its config folder; everything else is closed. `systemd-analyze
// security` rates the unit 1.2 of 10 ("OK"); the rest is the network, which mirror needs.
var Hardening = []string{
	// No gain of rights through a set-user-id program or file capabilities.
	"NoNewPrivileges=yes",
	// The whole file system is read-only for the service, except the folders below and /dev, /proc, /sys.
	"ProtectSystem=strict",
	"ReadWritePaths=/var/lib/mirror",
	// /home, /root, and /run/user are empty for the service.
	"ProtectHome=yes",
	// Own /tmp and /var/tmp, and a /dev without physical devices.
	"PrivateTmp=yes",
	"PrivateDevices=yes",
	"ProtectKernelTunables=yes",
	"ProtectKernelModules=yes",
	"ProtectKernelLogs=yes",
	"ProtectControlGroups=yes",
	"ProtectClock=yes",
	"ProtectHostname=yes",
	// Other processes are invisible in /proc. ProcSubset=pid stays off: Go reads /proc/sys/net/core/somaxconn
	// for the listen backlog.
	"ProtectProc=invisible",
	// IPv4 and IPv6 for the ports and the upstreams, AF_UNIX for the local socket.
	"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
	"RestrictNamespaces=yes",
	"RestrictRealtime=yes",
	"RestrictSUIDSGID=yes",
	"LockPersonality=yes",
	// Go writes no executable memory at run time.
	"MemoryDenyWriteExecute=yes",
	// The system calls of a common service, without those of @privileged and @resources; a call outside the list
	// ends the process.
	"SystemCallFilter=@system-service",
	"SystemCallFilter=~@privileged @resources",
	"SystemCallArchitectures=native",
	// No capability at all: the ports are above 1024.
	"CapabilityBoundingSet=",
	"AmbientCapabilities=",
	"RemoveIPC=yes",
	"KeyringMode=private",
	// Files the service creates are its own only.
	"UMask=0077",
}

// userHardening is the part of Hardening that works in a user service without user namespaces: the settings that
// systemd applies with seccomp or prctl. The settings that need a mount namespace imply PrivateUsers= in a user
// service and fail where unprivileged user namespaces are off (systemd.exec(5), "Sandboxing"), and a user service
// cannot drop a capability it never had.
var userHardening = []string{
	"NoNewPrivileges=yes",
	"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
	"RestrictNamespaces=yes",
	"RestrictRealtime=yes",
	"RestrictSUIDSGID=yes",
	"LockPersonality=yes",
	"MemoryDenyWriteExecute=yes",
	"SystemCallFilter=@system-service",
	"SystemCallFilter=~@privileged @resources",
	"SystemCallArchitectures=native",
	"UMask=0077",
}

const unitHead = `[Unit]
Description=mirror, a mirror and pull-through cache for software dependencies
After=network-online.target
Wants=network-online.target

[Service]
Type=exec
`

// systemUnit is the unit of the system service. StateDirectory and RuntimeDirectory make systemd create
// /var/lib/mirror and /run/mirror for the user mirror at each start; /run/mirror goes at each stop.
func systemUnit(l Layout) string {
	var b strings.Builder
	b.WriteString(unitHead)
	b.WriteString("User=" + linuxUser + "\nGroup=" + linuxUser + "\n")
	b.WriteString("ExecStart=" + l.Binary + " serve --config " + l.Config + "\n")
	b.WriteString("Restart=on-failure\nRestartSec=5s\n")
	b.WriteString("StateDirectory=mirror\nStateDirectoryMode=0700\n")
	b.WriteString("RuntimeDirectory=mirror\nRuntimeDirectoryMode=0750\n")
	for _, h := range Hardening {
		b.WriteString(h + "\n")
	}
	b.WriteString("\n[Install]\nWantedBy=multi-user.target\n")
	return b.String()
}

// userUnit is the unit of the user service. RuntimeDirectory is below $XDG_RUNTIME_DIR, /run/user/<uid>.
func userUnit(l Layout) string {
	var b strings.Builder
	b.WriteString(unitHead)
	b.WriteString("ExecStart=" + l.Binary + " serve --config " + l.Config + "\n")
	b.WriteString("Restart=on-failure\nRestartSec=5s\n")
	b.WriteString("RuntimeDirectory=mirror\nRuntimeDirectoryMode=0700\n")
	for _, h := range userHardening {
		b.WriteString(h + "\n")
	}
	b.WriteString("\n[Install]\nWantedBy=default.target\n")
	return b.String()
}

// plistUmask is the umask 077 in decimal: a property list has no octal integers (launchd.plist(5), Umask).
const plistUmask = "63"

// launchdPlist is the property list of the daemon (launchd.plist(5),
// https://keith.github.io/xcode-man-pages/launchd.plist.5.html). KeepAlive with SuccessfulExit false restarts mirror
// after a failure and leaves it stopped after a clean stop; InitGroups gives it the group mirror-operators.
func launchdPlist(l Layout) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
`)
	str := func(key, value string) {
		b.WriteString("\t<key>" + key + "</key>\n\t<string>" + xmlText(value) + "</string>\n")
	}
	str("Label", darwinLabel)
	b.WriteString("\t<key>ProgramArguments</key>\n\t<array>\n")
	for _, a := range []string{l.Binary, "serve", "--config", l.Config} {
		b.WriteString("\t\t<string>" + xmlText(a) + "</string>\n")
	}
	b.WriteString("\t</array>\n")
	str("UserName", darwinUser)
	str("GroupName", darwinUser)
	b.WriteString("\t<key>InitGroups</key>\n\t<true/>\n")
	b.WriteString("\t<key>RunAtLoad</key>\n\t<true/>\n")
	b.WriteString("\t<key>KeepAlive</key>\n\t<dict>\n\t\t<key>SuccessfulExit</key>\n\t\t<false/>\n\t</dict>\n")
	b.WriteString("\t<key>Umask</key>\n\t<integer>" + plistUmask + "</integer>\n")
	str("WorkingDirectory", l.Data)
	str("StandardOutPath", l.LogDir+"/mirror.log")
	str("StandardErrorPath", l.LogDir+"/mirror.log")
	b.WriteString("</dict>\n</plist>\n")
	return b.String()
}

func xmlText(s string) string {
	var b strings.Builder
	// EscapeText fails only when the writer fails; a strings.Builder never does.
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}
