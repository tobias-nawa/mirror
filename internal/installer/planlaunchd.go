// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"errors"
	"strconv"
)

// The programs of macOS that the daemon plan runs, at their fixed paths on the read-only system volume.
const (
	dscl        = "/usr/bin/dscl"
	dseditgroup = "/usr/sbin/dseditgroup"
	launchctl   = "/bin/launchctl"
)

// The ids of a role account: the usage text of `sysadminctl -roleAccount` asks for a name that starts with "_" and
// an id from 200 to 400, away from the ids from 501 on that macOS gives to people.
const (
	darwinIDLow  = 200
	darwinIDHigh = 400
)

// launchd plans the daemon: the hidden user and group _mirror, the group mirror-operators, the files below
// /Library/Application Support/mirror, and the property list in /Library/LaunchDaemons.
func (b *builder) launchd(o Options) {
	l := b.l
	newGroup, newUser := !b.groupExists(darwinUser), !b.userExists(darwinUser)
	if newGroup != newUser {
		b.fail(errors.New("one of the user _mirror and the group _mirror exists without the other. Remove it " +
			"with dscl, or create the other with the same id, then install again"))
		return
	}
	newOps := !b.groupExists(operators)
	id := 0
	if newUser {
		id = b.freeID(darwinIDLow, darwinIDHigh)
		b.questions = append(b.questions, "create the hidden user and group "+darwinUser+" with the id "+
			strconv.Itoa(id))
		b.darwinGroup(darwinUser, id, "mirror service")
		b.darwinUser(id)
	}
	if newOps {
		// The id of _mirror is not taken yet when both are new, so the group of the operators takes the next one.
		hi := darwinIDHigh
		if id != 0 {
			hi = id - 1
		}
		gid := b.freeID(darwinIDLow, hi)
		b.questions = append(b.questions, "create the group "+operators+" with the id "+strconv.Itoa(gid))
		b.darwinGroup(operators, gid, "mirror operators")
	}
	if newUser || newOps || !b.inGroup(darwinUser, operators) {
		b.run("so mirror can give the socket folder this group", dseditgroup, "-o", "edit", "-a", darwinUser,
			"-t", "user", operators)
	}
	b.files(o, rootFiles{owner: "root", group: "wheel"})
	b.dir(Step{Path: l.SocketDir, Mode: modeDirOps, Owner: darwinUser, Group: operators,
		Note: "the socket folder"})
	b.dir(Step{Path: l.LogDir, Mode: modeDirOps, Owner: darwinUser, Group: darwinUser, Note: "the log"})
	b.file(Step{Path: l.Unit, Data: []byte(launchdPlist(l)), Mode: modePublic, Owner: "root", Group: "wheel",
		Show: true, Note: "the daemon"}, false)
	b.run("start mirror at every boot", launchctl, "enable", "system/"+darwinLabel)
	b.bootout()
	b.run("start mirror now", launchctl, "bootstrap", "system", l.Unit)
	b.notes = append(b.notes, "Log: "+l.LogDir+"/mirror.log.",
		"Add operators to the group "+operators+": dseditgroup -o edit -a <name> -t user "+operators)
}

// bootout stops the daemon and removes it from launchd, so the bootstrap that follows loads the property list on
// disk: bootstrap fails for a service that is loaded, also one that a failed run of the installer left. launchctl(1)
// names no exit code for a service that is not loaded ("EXIT STATUS"), so every code counts as done: on an
// installation the bootstrap after it fails if the service is still loaded, and a removal checks with launchctl
// print that the daemon is gone.
func (b *builder) bootout() {
	b.add(Step{Kind: Run, Argv: []string{launchctl, "bootout", "system/" + darwinLabel}, AnyExit: true,
		Note: "stop mirror if it runs"}, "")
}

func (b *builder) freeID(lo, hi int) int {
	if b.err != nil {
		return 0
	}
	id, err := b.h.FreeID(lo, hi)
	if err != nil {
		b.fail(errors.Join(errNoID, err))
	}
	return id
}

// darwinGroup creates a group record with dscl (dscl(1)). The password "*" means no password.
func (b *builder) darwinGroup(name string, id int, real string) {
	path := "/Groups/" + name
	b.run("a group", dscl, ".", "-create", path)
	b.run("", dscl, ".", "-create", path, "PrimaryGroupID", strconv.Itoa(id))
	b.run("", dscl, ".", "-create", path, "RealName", real)
	b.run("", dscl, ".", "-create", path, "Password", "*")
}

// darwinUser creates the hidden user _mirror without a password, a login shell, or a home folder.
func (b *builder) darwinUser(id int) {
	path := "/Users/" + darwinUser
	b.run("the account of the service", dscl, ".", "-create", path)
	for _, kv := range [][2]string{{"UniqueID", strconv.Itoa(id)}, {"PrimaryGroupID", strconv.Itoa(id)},
		{"UserShell", "/usr/bin/false"}, {"NFSHomeDirectory", "/var/empty"}, {"RealName", "mirror service"},
		{"Password", "*"}, {"IsHidden", "1"}} {
		b.run("", dscl, ".", "-create", path, kv[0], kv[1])
	}
}

// launchdRemove plans the removal of the daemon.
func (b *builder) launchdRemove(purge bool) {
	l := b.l
	if b.exists(l.Unit) {
		b.bootout()
		// launchctl print fails for a service that launchd does not know (launchctl(1), "EXIT STATUS": an exit
		// code other than 0 when the subcommand fails). A daemon still loaded stops the removal before the
		// property list, the program, or the data are deleted.
		b.add(Step{Kind: Run, Argv: []string{launchctl, "print", "system/" + darwinLabel}, WantFail: true,
			Note: "check that mirror is no longer loaded"}, "")
	}
	b.remove(l.Unit)
	b.remove(l.Binary)
	if !purge {
		return
	}
	b.removeAll(l.ConfigDir)
	b.removeAll(l.LogDir)
	if b.userExists(darwinUser) {
		b.deleteAccount("the account of the service", dscl, ".", "-delete", "/Users/"+darwinUser)
	}
	for _, g := range []string{darwinUser, operators} {
		if b.groupExists(g) {
			b.deleteAccount("", dscl, ".", "-delete", "/Groups/"+g)
		}
	}
}
