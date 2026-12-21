// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import "strings"

// windows plans the service: the local group mirror-operators, the program in Program Files, the service that runs
// as the virtual account NT SERVICE\mirror, and the folders below ProgramData with access lists for that account.
// The virtual account exists from the moment the service is registered, so the service comes before the folders
// that name it (https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew).
func (b *builder) windows(o Options) {
	l := b.l
	net := l.Tools["net"]
	if !b.groupExists(operators) {
		b.run("the operators of the host: members may use the local socket", net, "localgroup", operators, "/add")
	}
	// Program Files gives write rights to Administrators, SYSTEM, and TrustedInstaller only, and read and execute
	// to every user: the folder and the program inherit that list.
	b.dir(Step{Path: l.BinaryDir})
	b.binary(Step{Path: l.Binary, Src: o.Executable})
	exists := false
	if b.err == nil {
		var err error
		if exists, err = b.h.ServiceExists(serviceName); err != nil {
			b.fail(err)
		}
	}
	keep := ""
	if exists {
		keep = "registered; mirror uninstall removes it"
	}
	b.add(Step{Kind: CreateService, Path: l.Binary, Service: &Service{Name: serviceName, Display: "mirror",
		Description: "mirror and pull-through cache for software dependencies", Account: windowsUser,
		Args: []string{"serve", "--config", l.Config}}}, keep)
	// The owner is Administrators: the service and every command accept it (decision 0025), and an elevated
	// administrator may set it without SeRestorePrivilege
	// (https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-setnamedsecurityinfow).
	full := []string{accountSystem, accountAdmins, windowsUser}
	b.dir(Step{Path: l.ConfigDir, ACL: &ACL{Owner: accountAdmins, Full: full, Read: []string{operators},
		Inherit: true}, Note: "the socket folder run below it is created by mirror serve"})
	b.key(Step{Path: l.Key, ACL: &ACL{Owner: accountAdmins, Full: full}, Note: "back it up: without it the " +
		"database cannot be read"})
	b.key(Step{Path: l.BlobKey, ACL: &ACL{Owner: accountAdmins, Full: full}, Blob: true})
	conf, err := ConfigFile(o.DefaultConfig, l)
	if err != nil {
		b.fail(err)
		return
	}
	b.file(Step{Path: l.Config, Data: []byte(conf), ACL: &ACL{Owner: accountAdmins,
		Full: []string{accountSystem, accountAdmins}, Read: []string{windowsUser, operators}},
		Note: "the default config file with these paths; the service and the operators read it and cannot " +
			"change it"}, true)
	b.dir(Step{Path: l.Data, ACL: &ACL{Owner: accountAdmins, Full: full, Inherit: true},
		Note: "the only folder the service writes"})
	b.add(Step{Kind: StartService, Path: serviceName}, "")
	b.notes = append(b.notes, "The service starts at every boot. Add operators to the local group "+operators+
		"; a new group counts from their next login.")
}

// windowsRemove plans the removal of the service. The program that runs the removal cannot delete itself on
// Windows, so a removal started from the installed program keeps it and says so.
func (b *builder) windowsRemove(purge bool, running string) {
	l := b.l
	exists := false
	if b.err == nil {
		var err error
		if exists, err = b.h.ServiceExists(serviceName); err != nil {
			b.fail(err)
		}
	}
	keep := ""
	if !exists {
		keep = "not registered"
	}
	b.add(Step{Kind: StopService, Path: serviceName}, keep)
	b.add(Step{Kind: DeleteService, Path: serviceName}, keep)
	if running != "" && sameWindowsPath(running, l.Binary) {
		b.add(Step{Kind: Remove, Path: l.Binary}, "this is the running program; delete "+l.BinaryDir+" after it "+
			"ends")
	} else {
		b.remove(l.Binary)
		b.remove(l.BinaryDir)
	}
	if !purge {
		return
	}
	b.removeAll(l.ConfigDir)
	if b.groupExists(operators) {
		b.run("the group of the operators", l.Tools["net"], "localgroup", operators, "/delete")
	}
}

// sameWindowsPath compares two paths as Windows does: without regard to case.
func sameWindowsPath(a, b string) bool {
	return strings.EqualFold(a, b)
}
