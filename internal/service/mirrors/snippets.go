// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package mirrors

import "strings"

// The snippets of each package client, as docs/screens/client-setup.md shows them with their sources: the address
// of the mirror, a placeholder for the token, and the CA of mirror where the client reads a file for it. A client
// that trusts the certificate store of the system gets no CA line.

// snippetInput is what the snippets of one mirror are built from.
type snippetInput struct {
	typ, url string
	// host is the host of the repository port; hostPort adds the port when the address names one.
	host, hostPort string
	// token is false for a mirror whose pulls need no token; ca is true when the client trusts the CA of mirror.
	token, ca bool
	// private are the private namespaces the mirror serves, for GONOSUMDB.
	private []string
}

func snippets(in snippetInput) []Snippet {
	var out []Snippet
	switch in.typ {
	case "go":
		out = goSnippets(in)
	case "npm":
		out = npmSnippets(in)
	case "pypi":
		out = pypiSnippets(in)
	case "cargo":
		out = cargoSnippets(in)
	case "nuget":
		out = nugetSnippets(in)
	case "maven":
		out = mavenSnippets(in)
	}
	if out == nil {
		out = []Snippet{}
	}
	return out
}

// lines joins lines with a line break after each.
func lines(l ...string) string { return strings.Join(l, "\n") + "\n" }

// netrc is the .netrc entry of the token: go looks it up by host and port when the URL has a port, so both are
// there (docs/concepts/02-user-flows.md, flow 3).
func netrc(client string, in snippetInput) []Snippet {
	if !in.token {
		return nil
	}
	machines := []string{in.host}
	if in.hostPort != in.host {
		machines = append(machines, in.hostPort)
	}
	var b []string
	for i, m := range machines {
		if i > 0 {
			b = append(b, "")
		}
		b = append(b, "machine "+m, "login token", "password "+tokenHolder)
	}
	return []Snippet{{Client: client, File: ".netrc", Content: lines(b...)}}
}

func goSnippets(in snippetInput) []Snippet {
	text := []string{"go env -w GOPROXY=" + strings.TrimSuffix(in.url, "/")}
	if len(in.private) > 0 {
		text = append(text, "go env -w GONOSUMDB="+strings.Join(in.private, ","))
	}
	return append([]Snippet{{Client: "go", File: "shell", Content: lines(text...)}}, netrc("go", in)...)
}

func npmSnippets(in snippetInput) []Snippet {
	text := []string{"registry=" + in.url}
	if in.token {
		text = append(text, "//"+strings.TrimPrefix(strings.TrimPrefix(in.url, "https://"), "http://")+
			":_authToken=${MIRROR_TOKEN}")
	}
	if in.ca {
		text = append(text, "cafile="+caHolder)
	}
	return append([]Snippet{{Client: "npm", File: ".npmrc", Content: lines(text...)}}, tokenVariable("npm",
		"MIRROR_TOKEN", in)...)
}

// tokenVariable is the shell line that sets the variable a snippet reads the token from.
func tokenVariable(client, name string, in snippetInput) []Snippet {
	if !in.token {
		return nil
	}
	return []Snippet{{Client: client, File: "shell", Content: lines("export " + name + "=" + tokenHolder)}}
}

func pypiSnippets(in snippetInput) []Snippet {
	text := []string{"[global]", "index-url = " + in.url + "simple/"}
	if in.ca {
		text = append(text, "cert = "+caHolder)
	}
	return append([]Snippet{{Client: "pip", File: "pip.conf", Content: lines(text...)}}, netrc("pip", in)...)
}

func cargoSnippets(in snippetInput) []Snippet {
	text := []string{"[registries.mirror]", `index = "sparse+` + in.url + `"`, "", "[source.crates-io]",
		`replace-with = "mirror"`}
	if in.ca {
		text = append(text, "", "[http]", `cainfo = "`+caHolder+`"`)
	}
	return append([]Snippet{{Client: "cargo", File: "config.toml", Content: lines(text...)}},
		tokenVariable("cargo", "CARGO_REGISTRIES_MIRROR_TOKEN", in)...)
}

func nugetSnippets(in snippetInput) []Snippet {
	text := []string{`<?xml version="1.0" encoding="utf-8"?>`, "<configuration>", "  <packageSources>",
		"    <clear />", `    <add key="mirror" value="` + in.url + `index.json" />`, "  </packageSources>"}
	if in.token {
		text = append(text, "  <packageSourceCredentials>", "    <mirror>",
			`      <add key="Username" value="token" />`, `      <add key="ClearTextPassword" value="%MIRROR_TOKEN%" />`,
			"    </mirror>", "  </packageSourceCredentials>")
	}
	text = append(text, "</configuration>")
	return append([]Snippet{{Client: "nuget", File: "nuget.config", Content: lines(text...)}},
		tokenVariable("nuget", "MIRROR_TOKEN", in)...)
}

func mavenSnippets(in snippetInput) []Snippet {
	text := []string{"<settings>", "  <mirrors>", "    <mirror>", "      <id>mirror</id>",
		"      <mirrorOf>*</mirrorOf>", "      <url>" + in.url + "</url>", "    </mirror>", "  </mirrors>"}
	if in.token {
		text = append(text, "  <servers>", "    <server>", "      <id>mirror</id>", "      <username>token</username>",
			"      <password>${env.MIRROR_TOKEN}</password>", "    </server>", "  </servers>")
	}
	text = append(text, "</settings>")
	out := []Snippet{{Client: "maven", File: "settings.xml", Content: lines(text...)}}
	var shell []string
	if in.token {
		shell = append(shell, "export MIRROR_TOKEN="+tokenHolder)
	}
	if in.ca {
		shell = append(shell, "keytool -importcert -alias mirror-ca -file "+caHolder+" -keystore mirror-trust.jks",
			`export MAVEN_OPTS="-Djavax.net.ssl.trustStore=<path of mirror-trust.jks>"`)
	}
	if len(shell) > 0 {
		out = append(out, Snippet{Client: "maven", File: "shell", Content: lines(shell...)})
	}
	return out
}
