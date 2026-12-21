// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"fmt"
	"slices"
)

// Candidate paths of the programs on Linux. Distributions that merged /usr have both; older ones only one
// (https://www.freedesktop.org/wiki/Software/systemd/TheCaseForTheUsrMerge/).
var (
	toolSystemctl = []string{"/usr/bin/systemctl", "/bin/systemctl"}
	toolUseradd   = []string{"/usr/sbin/useradd", "/sbin/useradd", "/usr/bin/useradd"}
	toolGroupadd  = []string{"/usr/sbin/groupadd", "/sbin/groupadd", "/usr/bin/groupadd"}
	toolUsermod   = []string{"/usr/sbin/usermod", "/sbin/usermod", "/usr/bin/usermod"}
	toolUserdel   = []string{"/usr/sbin/userdel", "/sbin/userdel", "/usr/bin/userdel"}
	toolGroupdel  = []string{"/usr/sbin/groupdel", "/sbin/groupdel", "/usr/bin/groupdel"}
	toolNologin   = []string{"/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/nologin"}
)

// systemdSystem plans the system service: the user mirror and the group mirror-operators, the program in
// /usr/local/bin, the config file and the key in /etc/mirror, the data in /var/lib/mirror, and the hardened unit.
func (b *builder) systemdSystem(o Options) {
	l := b.l
	systemctl := b.tool(toolSystemctl...)
	newGroup := !b.groupExists(operators)
	newUser := !b.userExists(linuxUser)
	switch {
	case newGroup && newUser:
		b.questions = append(b.questions, "create the system group "+operators+" and the system user "+linuxUser+
			" without login")
	case newUser:
		b.questions = append(b.questions, "create the system user "+linuxUser+" without login")
	case newGroup:
		b.questions = append(b.questions, "create the system group "+operators)
	}
	if newGroup {
		b.run("the operators of the host: members may use the local socket", b.tool(toolGroupadd...), "--system",
			operators)
	}
	if newUser {
		// --system takes an id from the system range and creates no home folder; --user-group gives the user a
		// group of its own name (useradd(8)).
		b.run("the account of the service", b.tool(toolUseradd...), "--system", "--user-group", "--no-create-home",
			"--home-dir", l.Data, "--shell", b.tool(toolNologin...), "--groups", operators, "--comment",
			"mirror service", linuxUser)
	} else {
		b.checkSystemUser()
		if !b.inGroup(linuxUser, operators) {
			// --append keeps the other groups; without it usermod removes them (usermod(8)).
			b.run("so mirror can give the socket folder this group", b.tool(toolUsermod...), "--append",
				"--groups", operators, linuxUser)
		}
	}
	b.files(o, rootFiles{owner: "root", group: "root"})
	b.file(Step{Path: l.Unit, Data: []byte(systemUnit(l)), Mode: modePublic, Owner: "root", Group: "root",
		Show: true, Note: "the hardened service"}, false)
	b.run("read the new unit", systemctl, "daemon-reload")
	b.run("start mirror now and at every boot", systemctl, "enable", "--now", unitName)
	b.notes = append(b.notes, "Log: journalctl -u "+unitName+". Status: mirror status --config "+l.Config+".",
		"Add operators to the group "+operators+"; a new group counts from their next login.")
}

// systemUIDMin is the first id of the accounts of people, UID_MIN of login.defs(5): useradd --system takes ids
// below it.
const systemUIDMin = 1000

// checkSystemUser refuses an existing user mirror that is not a system account without login: the service would
// run as an account that a person may use.
func (b *builder) checkSystemUser() {
	if b.err != nil {
		return
	}
	u, err := b.h.UserInfo(linuxUser)
	switch {
	case err != nil:
		b.fail(fmt.Errorf("cannot read the user %s: %w", linuxUser, err))
	case u.UID <= 0 || u.UID >= systemUIDMin:
		b.fail(fmt.Errorf("the user %s exists with the id %d, which is not the id of a system account. Remove "+
			"it with userdel, then install again", linuxUser, u.UID))
	case !slices.Contains(noLoginShells, u.Shell):
		b.fail(fmt.Errorf("the user %s exists with a login shell. Remove it with userdel, or set its shell to "+
			"nologin, then install again", linuxUser))
	}
}

// noLoginShells are the shells that refuse a login (nologin(8), false(1)).
var noLoginShells = append(append([]string{}, toolNologin...), "/bin/false", "/usr/bin/false")

// rootFiles names the owner of the files that the service may read but not change.
type rootFiles struct{ owner, group string }

// files plans the program, the config folder with the key and the config file, and the data folder, which every
// mode of Linux and macOS shares. In the user mode every owner is the user who runs the installer.
func (b *builder) files(o Options, r rootFiles) {
	l := b.l
	svcUser, svcGroup := linuxUser, linuxUser
	switch l.Mode {
	case Darwin:
		svcUser, svcGroup = darwinUser, darwinUser
	case LinuxUser:
		svcUser, svcGroup = "", ""
	}
	confMode, dirMode := modeShared, modeDir
	if l.Mode == LinuxUser {
		confMode, dirMode = modePrivate, modeDirPriv
	}
	b.dir(Step{Path: l.BinaryDir, Mode: modeDir, Owner: r.owner, Group: r.group})
	b.binary(Step{Path: l.Binary, Src: o.Executable, Mode: modeProgram, Owner: r.owner, Group: r.group})
	b.dir(Step{Path: l.ConfigDir, Mode: dirMode, Owner: r.owner, Group: r.group})
	b.key(Step{Path: l.Key, Mode: modePrivate, Owner: svcUser, Group: svcGroup, Note: "back it up: without it " +
		"the database cannot be read"})
	b.key(Step{Path: l.BlobKey, Mode: modePrivate, Owner: svcUser, Group: svcGroup, Blob: true})
	conf, err := ConfigFile(o.DefaultConfig, l)
	if err != nil {
		b.fail(err)
		return
	}
	// The group of the operators reads the config file: every command reads it to find the socket. The service
	// account is a member of that group.
	group := operators
	if l.Mode == LinuxUser {
		group = ""
	}
	note := "the default config file with these paths; the service and the operators read it and cannot change it"
	if l.Mode == LinuxUser {
		note = "the default config file with these paths"
	}
	b.file(Step{Path: l.Config, Data: []byte(conf), Mode: confMode, Owner: r.owner, Group: group, Note: note},
		true)
	b.dir(Step{Path: l.Data, Mode: modeDirPriv, Owner: svcUser, Group: svcGroup,
		Note: "the only folder the service writes"})
}

// systemdUser plans the user service: everything below the home folder, no root, no new account.
func (b *builder) systemdUser(o Options) {
	l := b.l
	systemctl := b.tool(toolSystemctl...)
	b.files(o, rootFiles{})
	b.dir(Step{Path: l.UnitDir, Mode: modeDir})
	b.file(Step{Path: l.Unit, Data: []byte(userUnit(l)), Mode: modePublic, Show: true,
		Note: "the user service"}, false)
	b.run("read the new unit", systemctl, "--user", "daemon-reload")
	b.run("start mirror now and at every login", systemctl, "--user", "enable", "--now", unitName)
	b.notes = append(b.notes, "Log: journalctl --user -u "+unitName+".",
		"To keep mirror running after you log out, run: loginctl enable-linger")
}

// systemdRemove plans the removal of the system or the user service.
func (b *builder) systemdRemove(purge bool) {
	l := b.l
	systemctl := b.tool(toolSystemctl...)
	scope := []string{systemctl}
	if l.Mode == LinuxUser {
		scope = append(scope, "--user")
	}
	if b.exists(l.Unit) {
		b.run("stop mirror and stop starting it", append(append([]string{}, scope...), "disable", "--now",
			unitName)...)
		b.remove(l.Unit)
		b.run("forget the unit", append(append([]string{}, scope...), "daemon-reload")...)
	} else {
		b.add(Step{Kind: Remove, Path: l.Unit}, "not there")
	}
	b.remove(l.Binary)
	if !purge {
		return
	}
	b.removeAll(l.Data)
	b.removeAll(l.ConfigDir)
	if l.Mode != LinuxSystem {
		return
	}
	// userdel also removes the group of the same name (userdel(8), USERGROUPS_ENAB).
	if b.userExists(linuxUser) {
		b.deleteAccount("the account of the service", b.tool(toolUserdel...), linuxUser)
	}
	if b.groupExists(operators) {
		b.deleteAccount("the group of the operators", b.tool(toolGroupdel...), operators)
	}
}
