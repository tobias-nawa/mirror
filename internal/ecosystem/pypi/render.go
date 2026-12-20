// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package pypi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// The API versions mirror states (https://packaging.python.org/en/latest/specifications/simple-repository-api/,
// "API Version History"). 1.1 adds versions, size, and upload-time; a page with a file of unknown size cannot
// claim it, because 1.1 makes size mandatory.
const (
	apiVersion   = "1.1"
	apiVersionNo = "1.0"
)

// uploadTimeLayout writes upload-time in the form of PEP 700: UTC, "Z", and up to six digits of fractional
// seconds, without trailing zeros.
const uploadTimeLayout = "2006-01-02T15:04:05.999999Z"

// Render writes the project list or a project page in the form of req.Form. A page lists only files that have a
// sha256 and are not hidden, by their version or by their path, with URLs below base, which must be an http or
// https URL. Every value comes from the parsed page, never as raw upstream text.
func (a *Adapter) Render(w io.Writer, req ecosystem.Request, md ecosystem.Metadata, hidden map[string]bool,
	base string) error {
	t, err := a.reparse(req)
	if err != nil {
		return err
	}
	if req.Form != MediaJSON && req.Form != MediaHTML && req.Form != MediaText {
		return errors.New("pypi: the request names no media type of the simple API")
	}
	var buf bytes.Buffer
	switch t.ep {
	case epRoot:
		renderRoot(&buf, req.Form)
	case epProject:
		if err := a.renderProject(&buf, req.Form, t.project, md, hidden, base); err != nil {
			return err
		}
	default:
		return errors.New("pypi: a file is served by the core from the blob store")
	}
	_, err = w.Write(buf.Bytes())
	return err
}

// shownFile is a file as the client sees it.
type shownFile struct {
	distFile
	url      string // without the hash fragment
	metadata bool   // the core metadata file is offered
}

// renderProject writes one project page. It returns ErrHidden when files exist and every one is hidden.
func (a *Adapter) renderProject(buf *bytes.Buffer, form, project string, md ecosystem.Metadata,
	hidden map[string]bool, base string) error {
	if !strings.HasPrefix(base, "https://") && !strings.HasPrefix(base, "http://") {
		return errors.New("pypi: the base URL is not an http or https URL")
	}
	base = strings.TrimSuffix(base, "/") + "/"
	files, err := a.parsePage(md.Raw, project)
	if err != nil {
		return err
	}
	var shown []shownFile
	anyHidden := false
	for _, f := range files {
		p := target{ep: epFile, project: project, filename: f.filename}.path()
		if hidden[f.version] || hidden[p] {
			anyHidden = true
			continue
		}
		if f.sha256 == "" {
			continue // the core blocks it with hash-missing; a page never offers a file without a hash
		}
		s := shownFile{distFile: f, url: base + p}
		s.metadata = f.metadataSHA256 != "" && !hidden[p+metadataSuffix]
		shown = append(shown, s)
	}
	if len(shown) == 0 && anyHidden {
		return ecosystem.ErrHidden
	}
	if form == MediaJSON {
		renderJSON(buf, project, shown)
		return nil
	}
	renderHTML(buf, project, shown)
	return nil
}

type jsonMeta struct {
	APIVersion string `json:"api-version"`
}

type jsonPage struct {
	Meta     jsonMeta   `json:"meta"`
	Name     string     `json:"name"`
	Files    []jsonFile `json:"files"`
	Versions []string   `json:"versions"`
}

type jsonFile struct {
	Filename       string            `json:"filename"`
	URL            string            `json:"url"`
	Hashes         map[string]string `json:"hashes"`
	RequiresPython string            `json:"requires-python,omitempty"`
	CoreMetadata   map[string]string `json:"core-metadata,omitempty"`
	Yanked         any               `json:"yanked,omitempty"`
	Size           *int64            `json:"size,omitempty"`
	UploadTime     string            `json:"upload-time,omitempty"`
}

// renderJSON writes the JSON form of PEP 691 with the fields of PEP 700. versions names the versions that have a
// listed file. The core metadata goes under core-metadata only: PEP 714 renamed the key because pip versions
// fail on the old one.
func renderJSON(buf *bytes.Buffer, project string, files []shownFile) {
	page := jsonPage{Meta: jsonMeta{APIVersion: apiVersion}, Name: project, Files: []jsonFile{}, Versions: []string{}}
	seen := make(map[string]bool)
	for _, f := range files {
		jf := jsonFile{
			Filename:       f.filename,
			URL:            f.url,
			Hashes:         map[string]string{HashSHA256: f.sha256},
			RequiresPython: f.requiresPython,
		}
		if f.metadata {
			jf.CoreMetadata = map[string]string{HashSHA256: f.metadataSHA256}
		}
		if f.yanked {
			jf.Yanked = true
			if f.yankedReason != "" {
				jf.Yanked = f.yankedReason
			}
		}
		if f.size >= 0 {
			jf.Size = &f.size
		} else {
			page.Meta.APIVersion = apiVersionNo
		}
		if !f.uploaded.IsZero() {
			jf.UploadTime = f.uploaded.UTC().Format(uploadTimeLayout)
		}
		page.Files = append(page.Files, jf)
		if !seen[f.version] {
			seen[f.version] = true
			page.Versions = append(page.Versions, f.version)
		}
	}
	// json.Marshal fails only on values such as channels and functions, which jsonPage does not hold.
	data, _ := json.Marshal(page)
	buf.Write(data)
}

// renderHTML writes the HTML form of PEP 503 with the attributes of PEP 592, PEP 658, and PEP 714. Every value is
// escaped, and the output is ASCII.
func renderHTML(buf *bytes.Buffer, project string, files []shownFile) {
	title := "Links for " + escape(project)
	buf.WriteString("<!DOCTYPE html>\n<html>\n  <head>\n    <meta name=\"pypi:repository-version\" content=\"" +
		apiVersion + "\">\n    <title>" + title + "</title>\n  </head>\n  <body>\n    <h1>" + title + "</h1>\n")
	for _, f := range files {
		buf.WriteString(`    <a href="` + escape(f.url+"#"+HashSHA256+"="+f.sha256) + `"`)
		if f.requiresPython != "" {
			buf.WriteString(` data-requires-python="` + escape(f.requiresPython) + `"`)
		}
		if f.metadata {
			buf.WriteString(` data-core-metadata="` + HashSHA256 + "=" + f.metadataSHA256 + `"`)
		}
		if f.yanked {
			// pip reads a yanked file from the presence of the attribute; a bare attribute has no value in
			// Python's HTML parser, so it always gets one.
			buf.WriteString(` data-yanked="` + escape(f.yankedReason) + `"`)
		}
		buf.WriteString(">" + escape(f.filename) + "</a><br>\n")
	}
	buf.WriteString("  </body>\n</html>\n")
}

// renderRoot writes an empty project list (see Metadata).
func renderRoot(buf *bytes.Buffer, form string) {
	if form == MediaJSON {
		buf.WriteString(`{"meta":{"api-version":"` + apiVersion + `"},"projects":[]}`)
		return
	}
	buf.WriteString("<!DOCTYPE html>\n<html>\n  <head>\n    <meta name=\"pypi:repository-version\" content=\"" +
		apiVersion + "\">\n    <title>Simple index</title>\n  </head>\n  <body>\n  </body>\n</html>\n")
}

// escape escapes text for an HTML attribute value or element content: the five characters with a meaning in
// HTML, and every character outside printable ASCII as a numeric reference.
func escape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '&':
			b.WriteString("&amp;")
		case r == '<':
			b.WriteString("&lt;")
		case r == '>':
			b.WriteString("&gt;")
		case r == '"':
			b.WriteString("&quot;")
		case r == '\'':
			b.WriteString("&#39;")
		case r < ' ' || r > '~':
			b.WriteString("&#" + strconv.Itoa(int(r)) + ";")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
