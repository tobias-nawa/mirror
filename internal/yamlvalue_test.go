// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

var yamlInt = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

// value returns the node as the values of encoding/json: a map, a list, a string, an int64, a bool, or nil. A plain
// scalar true, false, null, or a decimal integer is that value; every other scalar is a string.
func (n *yamlNode) value() any {
	switch n.kind {
	case yamlMap:
		m := make(map[string]any, len(n.keys))
		for _, k := range n.keys {
			m[k] = n.m[k].value()
		}
		return m
	case yamlList:
		l := make([]any, 0, len(n.list))
		for _, c := range n.list {
			l = append(l, c.value())
		}
		return l
	}
	if n.quoted {
		return n.text
	}
	switch n.text {
	case "true":
		return true
	case "false":
		return false
	case "null":
		return nil
	}
	if yamlInt.MatchString(n.text) {
		if v, err := strconv.ParseInt(n.text, 10, 64); err == nil {
			return v
		}
	}
	return n.text
}

// renderYAML writes n in the subset: two spaces per level, a map inside a list item starts on the line of the dash.
// The fuzz test reads what it writes and compares.
func renderYAML(n *yamlNode) string {
	var b strings.Builder
	renderBlock(&b, n, 0)
	return b.String()
}

func renderBlock(b *strings.Builder, n *yamlNode, indent int) {
	pad := strings.Repeat(" ", indent)
	switch n.kind {
	case yamlMap:
		for _, k := range n.keys {
			b.WriteString(pad + renderKey(k) + ":")
			renderChild(b, n.m[k], indent+2)
		}
	case yamlList:
		for _, c := range n.list {
			b.WriteString(pad + "-")
			if c.kind == yamlMap && len(c.keys) > 0 {
				var inner strings.Builder
				renderBlock(&inner, c, indent+2)
				b.WriteString(" " + strings.TrimPrefix(inner.String(), pad+"  "))
				continue
			}
			renderChild(b, c, indent+2)
		}
	}
}

func renderChild(b *strings.Builder, n *yamlNode, indent int) {
	switch {
	case n.kind == yamlScalar:
		b.WriteString(" " + renderScalar(n) + "\n")
	case n.kind == yamlList && n.flow:
		parts := make([]string, 0, len(n.list))
		for _, c := range n.list {
			parts = append(parts, renderScalar(c))
		}
		b.WriteString(" [" + strings.Join(parts, ", ") + "]\n")
	default:
		b.WriteString("\n")
		renderBlock(b, n, indent)
	}
}

func renderKey(k string) string {
	if checkPlain(k, 0) == nil && !strings.Contains(k, "[") && !strings.Contains(k, `"`) {
		return k
	}
	return quoteYAML(k)
}

func renderScalar(n *yamlNode) string {
	if n.quoted {
		return quoteYAML(n.text)
	}
	return n.text
}

// quoteYAML writes s as a double-quoted scalar with the escapes of JSON, which the reader decodes.
func quoteYAML(s string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSuffix(b.String(), "\n")
}
