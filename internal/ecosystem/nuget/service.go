// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package nuget

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
)

// maxResources bounds the resources of an upstream service index. nuget.org listed 41 on 2026-12-18. Starting
// value.
const maxResources = 1024

// registrationTypes are the @type values of the registration resource in the order the client prefers them
// (RegistrationsBaseUrl in ServiceTypes.cs of NuGet.Protocol). RegistrationsBaseUrl/Versioned is left out: its
// documents depend on a clientVersion member that the documentation does not describe. Only 3.6.0 lists
// SemVer 2.0.0 versions; with an older type such a version is missing, and mirror does not serve it
// (https://learn.microsoft.com/nuget/api/registration-base-url-resource#versioning).
var registrationTypes = []string{
	"RegistrationsBaseUrl/3.6.0", "RegistrationsBaseUrl/3.4.0", "RegistrationsBaseUrl/3.0.0-rc",
	"RegistrationsBaseUrl/3.0.0-beta", "RegistrationsBaseUrl",
}

var (
	errServiceVersion = errors.New("the service index does not have version 3")
	errNoRegistration = errors.New("the service index names no usable registration resource")
)

// parseService reads an upstream service index (https://learn.microsoft.com/nuget/api/service-index) and returns
// the URL of its registration resource, with a "/" at the end.
func parseService(raw []byte) (string, error) {
	m, ok := object(raw)
	if !ok {
		return "", errors.New("the service index is not a JSON object")
	}
	if v, ok := str(m["version"]); !ok || !strings.HasPrefix(v, "3.") {
		return "", errServiceVersion
	}
	resources, ok := array(m["resources"])
	if !ok {
		return "", errors.New("the service index has no list of resources")
	}
	if len(resources) > maxResources {
		return "", errors.New("the service index lists more resources than the limit")
	}
	found := make(map[string]string)
	for _, r := range resources {
		rm, ok := object(r)
		if !ok {
			continue
		}
		typ, ok1 := str(rm["@type"])
		id, ok2 := str(rm["@id"])
		// The client appends "<id>/index.json" to the URL, so a query would end up in the middle.
		if ok1 && ok2 && validURL(id) && !strings.Contains(id, "?") && found[typ] == "" {
			found[typ] = id
		}
	}
	for _, typ := range registrationTypes {
		if id := found[typ]; id != "" {
			return strings.TrimSuffix(id, "/") + "/", nil
		}
	}
	return "", errNoRegistration
}

// resource is one entry of mirror's service index.
type resource struct {
	ID      string `json:"@id"`
	Type    string `json:"@type"`
	Comment string `json:"comment"`
}

// renderService writes mirror's service index. It names the two resources that restore and package metadata need:
// the client restores from PackageBaseAddress alone when a source has it (HttpFileSystemBasedFindPackageByIdResource
// in NuGet.Protocol), and reads RegistrationsBaseUrl for the package details that Visual Studio and
// "dotnet list package" show. Publish, search, the catalog, and the links to the web pages of the upstream are
// left out, so the client sends nothing to the upstream and nothing that mirror does not decide.
func renderService(buf *bytes.Buffer, base string) {
	doc := struct {
		Version   string     `json:"version"`
		Resources []resource `json:"resources"`
	}{
		Version: "3.0.0",
		Resources: []resource{
			{base + "/" + flatPrefix, "PackageBaseAddress/3.0.0", "Package versions and .nupkg files that mirror serves"},
			{base + "/" + registrationPrefix, "RegistrationsBaseUrl/3.6.0", "Package metadata, SemVer 2.0.0 included"},
		},
	}
	data, _ := json.Marshal(doc) // a struct of strings always marshals
	buf.Write(data)
}
