// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path"
	"regexp"
	"strings"
)

const (
	pinsFile     = "tools/pins.txt"
	licensesFile = "docs/contribute/licenses.md"
)

var (
	usesRE    = regexp.MustCompile(`^\s*(?:-\s*)?uses:\s*([^\s#]+)\s*(#.*)?$`)
	imageRE   = regexp.MustCompile(`^\s*(?:image|container):\s*([^\s#]+)`)
	shaPinRE  = regexp.MustCompile(`^([\w.-]+/[\w.-]+)(?:/[\w./-]+)?@[0-9a-f]{40}$`)
	semverRE  = regexp.MustCompile(`^v\d+\.\d+\.\d+$`)
	versionRE = regexp.MustCompile(`#\s*v\d`)
	pipPinRE  = regexp.MustCompile(`^([A-Za-z0-9._-]+)==\d[\w.]*((\s+--hash=sha256:[0-9a-f]{64})+)$`)
)

// pin is one line of tools/pins.txt: a tool that `go run` builds from a module at an exact version. The go command
// checks the module against the checksum database.
type pin struct {
	name, module, version string
	line                  int
}

func parsePins(text string) ([]pin, []finding) {
	var pins []pin
	var bad []finding
	for i, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		module, version, ok := strings.Cut(fields[len(fields)-1], "@")
		if len(fields) != 2 || !ok || !semverRE.MatchString(version) {
			bad = append(bad, finding{pinsFile, i + 1, "the form is: name module@vX.Y.Z"})
			continue
		}
		pins = append(pins, pin{fields[0], module, version, i + 1})
	}
	return pins, bad
}

// gateDeps requires that every dependency is pinned and listed with its license: Go modules, tools, workflow
// actions, and container images.
func gateDeps(r *repo) []finding {
	licenses, err := r.read(licensesFile)
	if err != nil {
		return []finding{{licensesFile, 0, "missing"}}
	}
	listed := func(name string) bool { return strings.Contains(string(licenses), "`"+name+"`") }
	var out []finding
	if data, err := r.read(pinsFile); err == nil {
		pins, bad := parsePins(string(data))
		out = append(out, bad...)
		for _, p := range pins {
			if !listed(p.module) {
				out = append(out, finding{pinsFile, p.line, p.module + " is not listed in " + licensesFile})
			}
		}
	}
	if data, err := r.read("go.mod"); err == nil {
		for line, module := range goModRequires(string(data)) {
			if !listed(module) {
				out = append(out, finding{"go.mod", line, module + " is not listed in " + licensesFile})
			}
		}
	}
	for _, p := range r.files {
		data, _ := r.read(p)
		switch {
		case strings.HasPrefix(p, ".github/") && hasExt(p, ".yml", ".yaml"):
			out = append(out, workflowFindings(p, string(data), listed)...)
		case isPipFile(p):
			out = append(out, pipFindings(p, string(data), listed)...)
		}
	}
	return out
}

// isPipFile names the requirement files of pip: requirements.txt, requirements-dev.txt, and so on.
func isPipFile(p string) bool {
	base := path.Base(p)
	return strings.HasPrefix(base, "requirements") && hasExt(p, ".txt")
}

// pipFindings checks that every pip requirement has an exact version and at least one sha256 hash. With a hash, pip
// refuses a file that was swapped on the index.
func pipFindings(p, text string, listed func(string) bool) []finding {
	var out []finding
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		start := i
		req, _, _ := strings.Cut(lines[i], "#")
		for strings.HasSuffix(strings.TrimSpace(req), "\\") && i+1 < len(lines) {
			i++
			req = strings.TrimSuffix(strings.TrimSpace(req), "\\") + " " + strings.TrimSpace(lines[i])
		}
		req = strings.Join(strings.Fields(req), " ")
		if req == "" {
			continue
		}
		m := pipPinRE.FindStringSubmatch(req)
		switch {
		case m == nil:
			out = append(out, finding{p, start + 1, "the form is: name==version --hash=sha256:<64 hex digits>"})
		case !listed(m[1]):
			out = append(out, finding{p, start + 1, m[1] + " is not listed in " + licensesFile})
		}
	}
	return out
}

// goModRequires returns the required module paths of a go.mod file by line number, indirect ones included: a
// transitive dependency is code in the binary like any other.
func goModRequires(text string) map[int]string {
	out := map[int]string{}
	inBlock := false
	for i, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "//")
		fields := strings.Fields(line)
		switch {
		case len(fields) == 2 && fields[0] == "require" && fields[1] == "(":
			inBlock = true
		case len(fields) == 1 && fields[0] == ")":
			inBlock = false
		case inBlock && len(fields) == 2:
			out[i+1] = fields[0]
		case len(fields) == 3 && fields[0] == "require":
			out[i+1] = fields[1]
		}
	}
	return out
}

// workflowFindings checks that actions are pinned by a full commit SHA with the version as a comment, and that
// container images are pinned by digest. A tag can be moved to other code; a SHA cannot.
func workflowFindings(p, text string, listed func(string) bool) []finding {
	var out []finding
	for i, line := range strings.Split(text, "\n") {
		if m := usesRE.FindStringSubmatch(line); m != nil && !strings.HasPrefix(m[1], "./") {
			ref := strings.Trim(m[1], `"'`)
			pinned := shaPinRE.FindStringSubmatch(ref)
			switch {
			case strings.HasPrefix(ref, "docker://"):
				if !strings.Contains(ref, "@sha256:") {
					out = append(out, finding{p, i + 1, "container image is not pinned by @sha256 digest"})
				}
			case pinned == nil:
				out = append(out, finding{p, i + 1, "action is not pinned by a full commit SHA"})
			case !versionRE.MatchString(m[2]):
				out = append(out, finding{p, i + 1, "add the version as a comment after the SHA: # v1.2.3"})
			case !listed(pinned[1]):
				out = append(out, finding{p, i + 1, pinned[1] + " is not listed in " + licensesFile})
			}
		}
		if m := imageRE.FindStringSubmatch(line); m != nil && !strings.Contains(m[1], "@sha256:") {
			out = append(out, finding{p, i + 1, "container image is not pinned by @sha256 digest"})
		}
	}
	return out
}

// runTool runs a pinned tool with `go run module@version`, so no tool is installed by hand at a floating version.
func runTool(r *repo, name string, args []string) error {
	data, err := r.read(pinsFile)
	if err != nil {
		return err
	}
	pins, _ := parsePins(string(data))
	for _, p := range pins {
		if p.name != name {
			continue
		}
		cmd := exec.Command("go", append([]string{"run", p.module + "@" + p.version}, args...)...)
		cmd.Dir = r.root
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		return cmd.Run()
	}
	return fmt.Errorf("tool %q is not in %s", name, pinsFile)
}
