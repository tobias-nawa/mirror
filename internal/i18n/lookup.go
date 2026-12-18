// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package i18n

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// countArg is the placeholder that Plural fills with its number.
const countArg = "count"

// T returns the text of a plain key in lang, or in English when lang has no translation for it. args fill the
// placeholders by name. An unknown key, a plural key, or a missing argument is a programming error: T reports it
// and returns the key or the placeholder name in brackets, so the mistake shows on the page and fails a test.
func (c *Catalog) T(lang Tag, key string, args map[string]string) string {
	if c.kinds[key] != kindPlain {
		return c.misuse(key)
	}
	return c.render(lang, key, args)
}

// Plural returns the text of a plural key in lang for the number n, with n in the placeholder "count" (as decimal
// digits) and args in the others. Errors are handled as in T; an argument named "count" is one of them.
func (c *Catalog) Plural(lang Tag, key string, n int, args map[string]string) string {
	if c.kinds[key] != kindPlural {
		return c.misuse(key)
	}
	all := make(map[string]string, len(args)+1)
	maps.Copy(all, args)
	if _, ok := args[countArg]; ok {
		c.report(fmt.Errorf("i18n: key %q: Plural sets the argument %q itself; remove it from args", key, countArg))
	}
	all[countArg] = strconv.Itoa(n)
	return c.render(lang, key+":"+pluralCategory(n), all)
}

// Keys returns the keys that the catalog defines, sorted. A plural key is listed once, without its ":one" and
// ":other" suffix. A test of a UI package compares them with the keys the package uses.
func (c *Catalog) Keys() []string {
	return slices.Sorted(maps.Keys(c.kinds))
}

// Missing returns the keys, sorted, that have no translation in lang. It is empty for English. A test fails on it,
// so that a key is translated in the pull request that adds it.
func (c *Catalog) Missing(lang Tag) []string {
	if lang == English || lang >= numTags {
		return nil
	}
	var missing []string
	for _, key := range c.Keys() {
		id := key
		if c.kinds[key] == kindPlural {
			// The loader refuses a file with only one of the two forms translated.
			id = key + ":" + pluralCategories[0]
		}
		if _, ok := c.text[lang][id]; !ok {
			missing = append(missing, key)
		}
	}
	return missing
}

func (c *Catalog) misuse(key string) string {
	switch c.kinds[key] {
	case kindNone:
		c.report(fmt.Errorf("i18n: key %q is not in the English source file; add it there", key))
	case kindPlural:
		c.report(fmt.Errorf("i18n: key %q is a plural; call Plural", key))
	default:
		c.report(fmt.Errorf("i18n: key %q is not a plural; call T", key))
	}
	return "[" + key + "]"
}

func (c *Catalog) render(lang Tag, id string, args map[string]string) string {
	if lang >= numTags {
		c.report(fmt.Errorf("i18n: key %q: language %d is not known; English is used", id, lang))
		lang = English
	}
	m, ok := c.text[lang][id]
	if !ok {
		m = c.text[English][id]
	}
	var b strings.Builder
	for _, pt := range m {
		if pt.name == "" {
			b.WriteString(pt.text)
			continue
		}
		v, ok := args[pt.name]
		if !ok {
			c.report(fmt.Errorf("i18n: key %q: argument %q is missing", id, pt.name))
			v = "[" + pt.name + "]"
		}
		b.WriteString(v)
	}
	return b.String()
}

// pluralCategory returns the CLDR plural category of an integer for English and German. Both languages have the
// categories "one" (i = 1 and v = 0) and "other" (https://cldr.unicode.org/index/cldr-spec/plural-rules and
// https://www.unicode.org/cldr/charts/latest/supplemental/language_plural_rules.html). An integer has no visible
// fraction digits, so v = 0, and the rule uses the absolute value of the number.
func pluralCategory(n int) string {
	if n == 1 || n == -1 {
		return "one"
	}
	return "other"
}
