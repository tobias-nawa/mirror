// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"fmt"
	"strings"
)

// setting is one line of the default config file that the installer sets: the commented line as it stands in the
// file, and the key with its new value.
type setting struct {
	commented string
	key       string
	value     string
}

// ConfigFile returns the default config file with the paths of the layout set, so that the service, every command,
// and the operator use the same files. Every other line stays as `mirror config init` writes it. A line it cannot
// find is an error: the default file changed, and the installer must not write a file without the paths.
func ConfigFile(defaults string, l Layout) (string, error) {
	sets := []setting{
		{`# dir = "mirror-data/storage"`, "dir", l.join(l.Data, "storage")},
		{`# path = "mirror-data/mirror.db"`, "path", l.join(l.Data, "mirror.db")},
		{`# key_file = "mirror-data/database.key"`, "key_file", l.Key},
		{`# ca_dir = "mirror-data/ca"`, "ca_dir", l.join(l.Data, "ca")},
		{`# example: socket_dir = "/run/mirror"`, "socket_dir", l.SocketDir},
	}
	if l.Mode != LinuxUser {
		// A user service has no group: only the user can open its socket.
		sets = append(sets, setting{`# example: group = "mirror-operators"`, "group", operators})
	}
	out := defaults
	for _, s := range sets {
		if strings.Count(out, "\n"+s.commented+"\n") != 1 {
			return "", fmt.Errorf("the default config file has no line %q; the installer and the default file "+
				"disagree", s.commented)
		}
		line, err := tomlLine(s.key, s.value)
		if err != nil {
			return "", err
		}
		out = strings.Replace(out, "\n"+s.commented+"\n", "\n"+line+"\n", 1)
	}
	return out, nil
}

// tomlLine writes key = 'value' with a TOML literal string, which takes a Windows path without escapes
// (https://toml.io/en/v1.0.0#string). A value with a quote or a control character cannot be written that way.
func tomlLine(key, value string) (string, error) {
	for _, c := range value {
		if c == '\'' || c < 0x20 || c == 0x7f {
			return "", fmt.Errorf("the path %q cannot be written to the config file", value)
		}
	}
	return key + " = '" + value + "'", nil
}
