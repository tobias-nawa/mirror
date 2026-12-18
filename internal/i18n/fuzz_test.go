// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package i18n

import (
	"os"
	"strings"
	"testing"
	"testing/fstest"
)

// FuzzLoad feeds a source file and a German file to Load. Load must not panic, and a catalog it accepts must
// render every key in every language without a reported error when all arguments are given.
func FuzzLoad(f *testing.F) {
	en, err := os.ReadFile("testdata/en.xlf")
	if err != nil {
		f.Fatal(err)
	}
	de, err := os.ReadFile("testdata/de.xlf")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(en, de)
	f.Add(en, []byte{})
	f.Add(file(src("a", `A <ph id="n"/>`)).Data, file("de", tr("a", `A <ph id="n"/>`, `<ph id="n"/>`)).Data)
	f.Add(file(src("x:one", "1")+src("x:other", "2")).Data, []byte(`<!DOCTYPE x>`))
	f.Fuzz(func(t *testing.T, en, de []byte) {
		files := fstest.MapFS{"en.xlf": &fstest.MapFile{Data: en}}
		if len(de) > 0 {
			files["de.xlf"] = &fstest.MapFile{Data: de}
		}
		c, err := Load(files, func(err error) { t.Errorf("reported %v", err) })
		if err != nil {
			if !strings.HasPrefix(err.Error(), "i18n: ") {
				t.Fatalf("error without the package prefix: %v", err)
			}
			return
		}
		for _, key := range c.Keys() {
			for lang := English; lang < numTags; lang++ {
				renderAll(t, c, lang, key)
			}
		}
	})
}

// renderAll looks up a key with an argument for every placeholder of every form.
func renderAll(t *testing.T, c *Catalog, lang Tag, key string) {
	args := map[string]string{}
	ids := []string{key}
	if c.kinds[key] == kindPlural {
		ids = []string{key + ":one", key + ":other"}
	}
	for _, id := range ids {
		for _, name := range placeholders(c.text[English][id]) {
			args[name] = "x"
		}
	}
	if c.kinds[key] == kindPlural {
		delete(args, countArg)
		c.Plural(lang, key, 1, args)
		c.Plural(lang, key, 2, args)
		return
	}
	c.T(lang, key, args)
}
