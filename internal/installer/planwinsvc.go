// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"fmt"
	"strings"
	"time"
)

// windows plans the service: the local group mirror-operators, the program in Program Files, the service that runs
// as the virtual account NT SERVICE\mirror, and the folders below ProgramData with access lists for that account.
// The virtual account exists from the moment the service is registered, so the service comes before the folders
// that name it (https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew).
func (b *builder) windows(o Options) {
	l := b.l
	net := l.Tools["net"]
	if !b.groupExists(operators) {
		b.questions = append(b.questions, "create the local group "+operators)
		b.run("the operators of the host: members may use the local socket", net, "localgroup", operators, "/add")
	}
	// Program Files gives write rights to Administrators, SYSTEM, and TrustedInstaller only, and read and execute
	// to every user: the folder and the program inherit that list.
	b.dir(Step{Path: l.BinaryDir})
	b.binary(Step{Path: l.Binary, Src: o.Executable})
	b.service(Step{Kind: CreateService, Path: l.Binary, Service: &Service{Name: serviceName, Display: "mirror",
		Description: "mirror and pull-through cache for software dependencies", Account: windowsUser,
		Args: []string{"serve", "--config", l.Config}, Recovery: serviceRecovery}})
	// The owner is Administrators: the service and every command accept it (decision 0025), and an elevated
	// administrator may set it without SeRestorePrivilege
	// (https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-setnamedsecurityinfow). The service
	// reads the folder and cannot add, replace, or delete a file in it.
	admins := []string{accountSystem, accountAdmins}
	full := []string{accountSystem, accountAdmins, windowsUser}
	b.dir(Step{Path: l.ConfigDir, ACL: &ACL{Owner: accountAdmins, Full: admins, Read: []string{windowsUser,
		operators}, Inherit: true}, Note: "the service and the operators read it and cannot change it"})
	b.key(Step{Path: l.Key, ACL: &ACL{Owner: accountAdmins, Full: full}, Note: "back it up: without it the " +
		"database cannot be read"})
	b.key(Step{Path: l.BlobKey, ACL: &ACL{Owner: accountAdmins, Full: full}, Blob: true})
	conf, err := ConfigFile(o.DefaultConfig, l)
	if err != nil {
		b.fail(err)
		return
	}
	b.file(Step{Path: l.Config, Data: []byte(conf), ACL: &ACL{Owner: accountAdmins, Full: admins,
		Read: []string{windowsUser, operators}}, Note: "the default config file with these paths"}, true)
	b.dir(Step{Path: l.Data, ACL: &ACL{Owner: accountAdmins, Full: full, Inherit: true},
		Note: "the only folder the service writes; mirror serve creates the socket folder run in it"})
	b.add(Step{Kind: StartService, Path: serviceName}, "")
	b.notes = append(b.notes, "The service starts at every boot. Log: the Windows event log Application, "+
		"source mirror.", "Add operators to the local group "+operators+"; a new group counts from their next login.")
}

// serviceRecovery restarts the service 5 seconds after a crash or an end with an exit code other than 0, three
// times; the count of failures starts again after a day without one.
var serviceRecovery = Recovery{Restarts: 3, Delay: 5 * time.Second, Reset: 24 * time.Hour, OnExitCode: true}

// service registers the service unless it is registered. A service of that name with another program, other
// arguments, another account, or a restricted SID is refused: the installer never starts a service it did not
// define.
func (b *builder) service(s Step) {
	cfg := b.serviceConfig(s.Service.Name)
	if b.err != nil {
		return
	}
	if cfg == nil {
		b.add(s, "")
		return
	}
	want := windowsCommandLine(append([]string{s.Path}, s.Service.Args...))
	if cfg.Command != want || !strings.EqualFold(cfg.Account, s.Service.Account) || !cfg.UnrestrictedSID {
		b.fail(fmt.Errorf("the service %s exists with another program, other arguments, or another account. "+
			"Run mirror uninstall with the program that installed it, then install again", s.Service.Name))
		return
	}
	b.add(s, "registered with this program and account; mirror uninstall removes it")
}

func (b *builder) serviceConfig(name string) *ServiceConfig {
	if b.err != nil {
		return nil
	}
	cfg, err := b.h.ServiceConfig(name)
	if err != nil {
		b.fail(fmt.Errorf("cannot read the service %s: %w", name, err))
	}
	return cfg
}

// windowsRemove plans the removal of the service. The program that runs the removal cannot delete itself on
// Windows, so a removal started from the installed program keeps it and says so.
func (b *builder) windowsRemove(purge bool, running string) {
	l := b.l
	keep := ""
	if b.serviceConfig(serviceName) == nil {
		keep = "not registered"
	}
	b.add(Step{Kind: StopService, Path: serviceName}, keep)
	b.add(Step{Kind: DeleteService, Path: serviceName, Note: "and its source of the event log"}, keep)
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
		b.deleteAccount("the group of the operators", l.Tools["net"], "localgroup", operators, "/delete")
	}
}

// sameWindowsPath compares two paths as Windows does: without regard to case.
func sameWindowsPath(a, b string) bool {
	return strings.EqualFold(a, b)
}
