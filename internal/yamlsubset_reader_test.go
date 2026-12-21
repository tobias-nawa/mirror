// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"reflect"
	"strings"
	"testing"
)

func TestYAMLSubsetReads(t *testing.T) {
	t.Parallel()
	doc := `# a comment
openapi: "3.1.1"
info:
  title: "a \"b\" \\ \/ \n\t\r\b\f \u00e9" # comment after a value
  count: 12
  negative: -3
  yes: true
  no: false
  nothing: null
  word: plain text-with:colon
paths:
  /api/v1/{x}:
    get:
      tags: ["a", b, "c, d"]
      empty: []
      security:
        - apiToken: ["packages.read"]
        - other: []
      list:
        - "one"
        - two
        - name: a
          in: query
"200": "quoted key"
`
	n, err := parseYAML([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	v := n.value().(map[string]any)
	info := v["info"].(map[string]any)
	want := map[string]any{"title": "a \"b\" \\ / \n\t\r\b\f \u00e9", "count": int64(12), "negative": int64(-3),
		"yes": true, "no": false, "nothing": nil, "word": "plain text-with:colon"}
	if !reflect.DeepEqual(info, want) {
		t.Errorf("info = %#v", info)
	}
	get := v["paths"].(map[string]any)["/api/v1/{x}"].(map[string]any)["get"].(map[string]any)
	if !reflect.DeepEqual(get["tags"], []any{"a", "b", "c, d"}) || !reflect.DeepEqual(get["empty"], []any{}) {
		t.Errorf("tags = %#v, empty = %#v", get["tags"], get["empty"])
	}
	sec := get["security"].([]any)
	if !reflect.DeepEqual(sec[0], map[string]any{"apiToken": []any{"packages.read"}}) {
		t.Errorf("security = %#v", sec)
	}
	list := get["list"].([]any)
	if len(list) != 3 || list[0] != "one" || list[1] != "two" ||
		!reflect.DeepEqual(list[2], map[string]any{"name": "a", "in": "query"}) {
		t.Errorf("list = %#v", list)
	}
	if v["200"] != "quoted key" || n.keys[0] != "openapi" {
		t.Errorf("200 = %#v, keys %v", v["200"], n.keys)
	}
}

func TestYAMLSubsetRefuses(t *testing.T) {
	t.Parallel()
	for name, doc := range map[string]string{
		"empty":               "# only a comment\n",
		"not UTF-8":           "a: \"\xff\"\n",
		"tab":                 "a:\n\tb: 1\n",
		"carriage return":     "a: 1\r\n",
		"second document":     "a: 1\n---\nb: 2\n",
		"directive":           "%YAML 1.2\na: 1\n",
		"document end":        "a: 1\n...\n",
		"indented start":      "  a: 1\n",
		"anchor":              "a: &x 1\n",
		"alias":               "a: *x\n",
		"tag":                 "a: !!str 1\n",
		"block scalar":        "a: |\n  text\n",
		"folded scalar":       "a: >\n  text\n",
		"flow map":            "a: {b: 1}\n",
		"single quotes":       "a: 'x'\n",
		"duplicate key":       "a: 1\na: 2\n",
		"empty value":         "a:\nb: 1\n",
		"open quote":          "a: \"x\n",
		"open quote in list":  "a: [\"x]\n",
		"text after a quote":  "a: \"x\" y\n",
		"bad escape":          "a: \"\\q\"\n",
		"short u escape":      "a: \"\\u12\"\n",
		"bad u escape":        "a: \"\\uzzzz\"\n",
		"escape at the end":   "a: \"x\\\"\n",
		"open flow list":      "a: [\"x\"\n",
		"nested flow list":    "a: [[1]]\n",
		"empty flow item":     "a: [x, ]\n",
		"no comma":            "a: [\"x\" \"y\"]\n",
		"empty item":          "a:\n  -\n",
		"dash without space":  "a:\n  -x: 1\n  - y\n",
		"deeper line":         "a: 1\n  b: 2\n",
		"deeper after a map":  "a:\n  b: 1\n    c: 2\n",
		"list then map":       "a:\n  - x\n  b: 1\n",
		"plain with colon":    "a: b: c\n",
		"plain ends in colon": "a: b:\n",
		"question key":        "? a\n",
		"line without key":    "a: 1\nplain\n",
		"quoted key no colon": "\"a\" b\n",
		"bad quoted key":      "\"a: 1\n",
		"bad plain key":       "&a: 1\n",
		"list key":            "[a]: 1\n",
		"bad item key":        "- &a: 1\n",
		"bad item value":      "- a: &b\n",
		"bad item scalar":     "- &b\n",
		"bad flow item":       "a: [&b]\n",
		"bad quoted flow":     "a: [\"\\q\"]\n",
		"bad block value":     "a:\n  b: &c\n",
		"bad quoted key esc":  "\"\\q\": 1\n",
		"too deep":            deepYAML(maxYAMLDepth + 2),
	} {
		if _, err := parseYAML([]byte(doc)); err == nil {
			t.Errorf("%s: no error for %q", name, doc)
		}
	}
}

// deepYAML returns a map nested n levels deep.
func deepYAML(n int) string {
	var b strings.Builder
	for i := range n {
		b.WriteString(strings.Repeat(" ", i) + "k:\n")
	}
	b.WriteString(strings.Repeat(" ", n) + "v: 1\n")
	return b.String()
}

func TestYAMLSubsetRendersWhatItReads(t *testing.T) {
	t.Parallel()
	for _, doc := range []string{yamlSeedDoc, "a:\n  - b: 1\n    c:\n      - \"x\"\n      - y\n  - [1, \"2\"]\n  - []\n"} {
		checkRoundTrip(t, []byte(doc))
	}
}

const yamlSeedDoc = `a: "x"
b:
  - c: 1
    d: ["e", f]
  - "g"
"h i": j
k:
  l: true
`

func checkRoundTrip(t *testing.T, data []byte) {
	t.Helper()
	n, err := parseYAML(data)
	if err != nil {
		return
	}
	out := renderYAML(n)
	again, err := parseYAML([]byte(out))
	if err != nil {
		t.Fatalf("the rendered document does not read: %v\n%s\nfrom\n%q", err, out, data)
	}
	if !reflect.DeepEqual(n.value(), again.value()) {
		t.Fatalf("round trip differs:\n%#v\n%#v\n%s", n.value(), again.value(), out)
	}
}

// FuzzYAMLSubset reads any input without a panic, and what it reads, written in the subset, reads to the same values.
func FuzzYAMLSubset(f *testing.F) {
	for _, s := range []string{yamlSeedDoc, "a: 1\n", "- a: [\"b\", c]\n  d: \"\\u00e9\"\n", "a:\n  - x\n  - y: z\n",
		"a: \"#\" # c\n", "a: [x, \"y, z\"]\n", "\"k\": v\n"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		checkRoundTrip(t, data)
	})
}
