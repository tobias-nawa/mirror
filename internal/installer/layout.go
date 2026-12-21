// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
)

// Mode is the kind of installation: the system and whether it serves the whole machine or one user.
type Mode int

// The modes of decision 0078.
const (
	// LinuxSystem is a systemd system service that runs as the system user mirror.
	LinuxSystem Mode = iota + 1
	// LinuxUser is a systemd user service of the account that runs the installer, without root.
	LinuxUser
	// Darwin is a launchd daemon that runs as the hidden user _mirror.
	Darwin
	// Windows is a service that runs as the virtual account NT SERVICE\mirror.
	Windows
)

// String names the mode in the output of a dry run.
func (m Mode) String() string {
	switch m {
	case LinuxSystem:
		return "Linux server, systemd system service"
	case LinuxUser:
		return "Linux single user, systemd user service"
	case Darwin:
		return "macOS, launchd daemon"
	case Windows:
		return "Windows service"
	}
	return "unknown mode " + strconv.Itoa(int(m))
}

// Names of the accounts, the group, and the service. They are fixed: the installer takes no name from its input, so
// no name reaches a command line from outside the binary.
const (
	serviceName   = "mirror"
	linuxUser     = "mirror"
	darwinUser    = "_mirror"
	operators     = "mirror-operators"
	windowsUser   = `NT SERVICE\mirror`
	darwinLabel   = "mirror"
	unitName      = "mirror.service"
	configName    = "mirror.toml"
	keyName       = "database.key"
	blobKeyName   = "blob.key"
	maxPathLength = 1024
)

// Layout holds the paths of one installation. Every path is fixed per mode, except the home folder and the user id
// of LinuxUser and the known folders of Windows, which come from the system, never from a flag.
type Layout struct {
	Mode Mode
	// Binary is where the installer copies the running program; the service runs this copy.
	Binary string
	// BinaryDir is the folder of Binary, created when missing.
	BinaryDir string
	// ConfigDir holds the config file and the database key.
	ConfigDir string
	// Config is the config file.
	Config string
	// Key is the database key file.
	Key string
	// BlobKey is the key file of encrypted blobs, next to Key (decision 0072).
	BlobKey string
	// Data is the one folder the service writes: the database, the storage folder, and the CA.
	Data string
	// SocketDir is the folder of the local socket.
	SocketDir string
	// Unit is the service definition: the systemd unit or the launchd property list. Empty on Windows.
	Unit string
	// UnitDir is the folder of Unit, created when missing (LinuxUser only).
	UnitDir string
	// LogDir is the folder of the log file on macOS. Empty elsewhere: the journal and the service manager keep the
	// log.
	LogDir string
	// Tools are the absolute paths of the programs the steps run, by name.
	Tools map[string]string
	// sep is the path separator of the target system.
	sep string
}

// SystemPaths are the folders of the target system that the installer does not choose.
type SystemPaths struct {
	// Home is the home folder of the user, for LinuxUser.
	Home string
	// UID is the user id, for LinuxUser: pam_systemd puts the runtime folder of a user at /run/user/<uid>.
	UID int
	// ProgramFiles and ProgramData are the known folders of Windows (FOLDERID_ProgramFiles, FOLDERID_ProgramData).
	ProgramFiles string
	ProgramData  string
	// SystemDir is the system folder of Windows (GetSystemDirectory), which holds net.exe.
	SystemDir string
}

// NewLayout returns the paths of the mode. It refuses a system folder that is not absolute or that holds a
// character that a unit file, a property list, or the config file would need to quote.
func NewLayout(m Mode, sys SystemPaths) (Layout, error) {
	var l Layout
	switch m {
	case LinuxSystem:
		l = unixLayout("/usr/local/bin", "/etc/mirror", "/var/lib/mirror", "/run/mirror")
		l.Unit = "/etc/systemd/system/" + unitName
	case LinuxUser:
		if err := checkPath(sys.Home, "/"); err != nil {
			return Layout{}, fmt.Errorf("home folder: %w", err)
		}
		if sys.UID <= 0 {
			return Layout{}, errors.New("a user service runs as an account other than root; run the installer as " +
				"that account, or install the system service without --user")
		}
		home := path.Clean(sys.Home)
		l = unixLayout(home+"/.local/bin", home+"/.config/mirror", home+"/.local/share/mirror",
			"/run/user/"+strconv.Itoa(sys.UID)+"/mirror")
		l.UnitDir = home + "/.config/systemd/user"
		l.Unit = l.UnitDir + "/" + unitName
	case Darwin:
		base := "/Library/Application Support/mirror"
		l = unixLayout("/usr/local/bin", base, base+"/data", base+"/run")
		l.Unit = "/Library/LaunchDaemons/" + darwinLabel + ".plist"
		l.LogDir = "/Library/Logs/mirror"
	case Windows:
		return windowsLayout(sys)
	default:
		return Layout{}, fmt.Errorf("unknown installation mode %d", m)
	}
	l.Mode = m
	return l, nil
}

func unixLayout(bin, conf, data, socket string) Layout {
	return Layout{
		Binary:    bin + "/mirror",
		BinaryDir: bin,
		ConfigDir: conf,
		Config:    conf + "/" + configName,
		Key:       conf + "/" + keyName,
		BlobKey:   conf + "/" + blobKeyName,
		Data:      data,
		SocketDir: socket,
		sep:       "/",
	}
}

func windowsLayout(sys SystemPaths) (Layout, error) {
	for _, p := range []struct{ name, dir string }{{"Program Files", sys.ProgramFiles},
		{"ProgramData", sys.ProgramData}, {"system folder", sys.SystemDir}} {
		if err := checkPath(p.dir, `\`); err != nil {
			return Layout{}, fmt.Errorf("%s: %w", p.name, err)
		}
	}
	bin := winJoin(sys.ProgramFiles, "mirror")
	conf := winJoin(sys.ProgramData, "mirror")
	return Layout{
		Mode:      Windows,
		Binary:    winJoin(bin, "mirror.exe"),
		BinaryDir: bin,
		ConfigDir: conf,
		Config:    winJoin(conf, configName),
		Key:       winJoin(conf, keyName),
		BlobKey:   winJoin(conf, blobKeyName),
		Data:      winJoin(conf, "data"),
		SocketDir: winJoin(winJoin(conf, "data"), "run"),
		Tools:     map[string]string{"net": winJoin(sys.SystemDir, "net.exe")},
		sep:       `\`,
	}, nil
}

func winJoin(dir, name string) string {
	return strings.TrimRight(dir, `\`) + `\` + name
}

// join appends a name to a folder of the layout with the separator of the target system.
func (l Layout) join(dir, name string) string {
	return strings.TrimRight(dir, l.sep) + l.sep + name
}

// checkPath refuses a path from the system that the installer would have to quote: it must be absolute and hold only
// letters, digits, and the characters of a plain path. On Windows the drive letter and its colon are allowed, and a
// space and parentheses, because "Program Files (x86)" has them; every file that names such a path quotes it.
func checkPath(p, sep string) error {
	if p == "" || len(p) > maxPathLength {
		return errors.New("the path is empty or longer than 1024 bytes")
	}
	rest := p
	if sep == `\` {
		if len(p) < 3 || !isLetter(p[0]) || p[1] != ':' || p[2] != '\\' {
			return fmt.Errorf("%q is not an absolute path with a drive letter", p)
		}
		rest = p[2:]
	} else if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("%q is not an absolute path", p)
	}
	for i := 0; i < len(rest); i++ {
		if !plainByte(rest[i], sep) {
			return fmt.Errorf("%q holds the character %q; the installer takes paths of letters, digits, and . _ - + @",
				p, string(rest[i]))
		}
	}
	for _, part := range strings.Split(rest, sep) {
		if part == ".." {
			return fmt.Errorf("%q holds \"..\"", p)
		}
	}
	return nil
}

// plainByte reports a byte that a path may hold without quotes: a letter, a digit, the separator, or one of
// . _ - + @, and on Windows also a space and parentheses.
func plainByte(c byte, sep string) bool {
	if isLetter(c) || (c >= '0' && c <= '9') || strings.IndexByte("._-+@"+sep, c) >= 0 {
		return true
	}
	return sep == `\` && strings.IndexByte(" ()", c) >= 0
}

func isLetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}
