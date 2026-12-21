// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package mirrors

import (
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
)

// The effective policy and cache values of a mirror: the first of the mirror, its package type, and the global level
// that sets a key, else the built-in default (docs/concepts/04-policy-model.md, "Inheritance";
// docs/concepts/09-storage-and-cache.md). The source of a value is the file when the file sets that key, the
// database for a key of a mirror of the database, and the default for a built-in value.

// levels are the three levels of one mirror.
type levels struct {
	s    *config.Settings
	name string
	m    *config.Mirror
	t    *config.TypeSettings
}

func levelsOf(s *config.Settings, name string, m *config.Mirror) levels {
	t := s.Types[m.Type]
	if t == nil {
		t = &config.TypeSettings{}
	}
	return levels{s: s, name: name, m: m, t: t}
}

// source returns the source of the key path at a level.
func (l levels) source(level, key string) string {
	switch level {
	case levelMirror:
		if l.m.Database {
			return sourceDatabase
		}
		key = prefix(l.name) + key
	case levelType:
		key = "types." + l.m.Type + "." + key
	}
	if l.s.FromFile(key) {
		return sourceFile
	}
	if level == levelGlobal {
		return sourceDefault
	}
	return sourceDatabase
}

// pick returns the value of key at the first level of mirror, type, and global whose get returns ok.
func (l levels) pick(key string, get func(p config.Policy) (any, bool)) (EffectiveValue, bool) {
	for _, lv := range []struct {
		name string
		p    config.Policy
	}{{levelMirror, l.m.Policy}, {levelType, l.t.Policy}, {levelGlobal, l.s.Policy}} {
		if v, ok := get(lv.p); ok {
			return EffectiveValue{Value: v, Source: l.source(lv.name, "policy."+key), Level: lv.name}, true
		}
	}
	return EffectiveValue{}, false
}

// hasCooldown reports whether the package type of the mirror has a cooldown and a dry run
// (docs/screens/mirror-add.md, "Without a cooldown").
func (l levels) hasCooldown() bool {
	switch l.m.Type {
	case "oci", "rpm", "apt", "apk", "pacman":
		return false
	}
	return true
}

func (l levels) cooldown() (EffectiveValue, bool) {
	if !l.hasCooldown() {
		return EffectiveValue{}, false
	}
	return l.pick("cooldown", func(p config.Policy) (any, bool) {
		if p.Cooldown == nil {
			return nil, false
		}
		return config.FormatDuration(*p.Cooldown), true
	})
}

func (l levels) dryRun() EffectiveValue {
	v, ok := l.pick("dry_run", func(p config.Policy) (any, bool) {
		if p.DryRun == nil {
			return nil, false
		}
		return *p.DryRun, true
	})
	if !ok {
		return EffectiveValue{Value: false, Source: sourceDefault, Level: levelGlobal}
	}
	return v
}

func (l levels) dryRunUntil() (EffectiveValue, bool) {
	return l.pick("dry_run_until", func(p config.Policy) (any, bool) {
		switch {
		case p.DryRunUntil == nil:
			return nil, false
		case p.DryRunUntil.Never:
			return "never", true
		}
		return p.DryRunUntil.Time.UTC().Format(time.RFC3339), true
	})
}

// installScripts is the setting of npm, which no other package type has.
func (l levels) installScripts() (EffectiveValue, bool) {
	if l.m.Type != "npm" {
		return EffectiveValue{}, false
	}
	v, ok := l.pick("install_scripts", func(p config.Policy) (any, bool) {
		return p.InstallScripts, p.InstallScripts != ""
	})
	if !ok {
		return EffectiveValue{Value: config.DefaultInstallScripts, Source: sourceDefault, Level: levelGlobal}, true
	}
	return v, true
}

// externalSources is the setting of npm and Cargo (decision 0044). The loader writes the built-in value, block, on
// the mirror level, so the value is the default unless the file sets the key, or the database sets allow; a mirror
// of the database that stores block shows the default it equals.
func (l levels) externalSources() (EffectiveValue, bool) {
	v := l.m.Policy.ExternalSources
	if l.m.Type != "npm" && l.m.Type != "cargo" || v == "" {
		return EffectiveValue{}, false
	}
	switch {
	case !l.m.Database && l.s.FromFile(prefix(l.name)+"policy.external_sources"):
		return EffectiveValue{Value: v, Source: sourceFile, Level: levelMirror}, true
	case l.m.Database && v != "block":
		return EffectiveValue{Value: v, Source: sourceDatabase, Level: levelMirror}, true
	}
	return EffectiveValue{Value: v, Source: sourceDefault, Level: levelGlobal}, true
}

// policy returns the effective policy of the mirror for getMirrorConfig.
func (l levels) policy() map[string]EffectiveValue {
	out := map[string]EffectiveValue{}
	if v, ok := l.cooldown(); ok {
		out["cooldown"] = v
	}
	if l.hasCooldown() {
		out["dry_run"] = l.dryRun()
		if v, ok := l.dryRunUntil(); ok {
			out["dry_run_until"] = v
		}
	}
	if v, ok := l.installScripts(); ok {
		out["install_scripts"] = v
	}
	if v, ok := l.externalSources(); ok {
		out["external_sources"] = v
	}
	return out
}

// cacheOf returns the effective cache settings of the mirror name of s: mode, max_size, max_unused, and
// stale_if_down from the mirror or the global level; max_artifact_size and metadata_ttl also from the package type
// and from the built-in values of the type.
func cacheOf(s *config.Settings, name string, m *config.Mirror) map[string]EffectiveValue {
	l := levelsOf(s, name, m)
	out := map[string]EffectiveValue{}
	pick := func(key string, get func(c config.Cache) (any, bool), withType bool) {
		lvs := []struct {
			name string
			c    config.Cache
		}{{levelMirror, m.Cache}}
		if withType {
			lvs = append(lvs, struct {
				name string
				c    config.Cache
			}{levelType, l.t.Cache})
		}
		lvs = append(lvs, struct {
			name string
			c    config.Cache
		}{levelGlobal, s.Cache})
		for _, lv := range lvs {
			if v, ok := get(lv.c); ok {
				out[key] = EffectiveValue{Value: v, Source: l.source(lv.name, "cache."+key), Level: lv.name}
				return
			}
		}
	}
	pick("mode", func(c config.Cache) (any, bool) { return c.Mode, c.Mode != "" }, false)
	pick("max_size", size(func(c config.Cache) *config.Size { return c.MaxSize }), false)
	pick("max_unused", duration(func(c config.Cache) *time.Duration { return c.MaxUnused }), false)
	pick("stale_if_down", duration(func(c config.Cache) *time.Duration { return c.StaleIfDown }), false)
	pick("max_artifact_size", size(func(c config.Cache) *config.Size { return c.MaxArtifactSize }), true)
	pick("metadata_ttl", duration(func(c config.Cache) *time.Duration { return c.MetadataTTL }), true)
	if maxArtifact, ttl, ok := config.TypeCacheDefaults(m.Type); ok {
		if _, set := out["max_artifact_size"]; !set {
			out["max_artifact_size"] = EffectiveValue{Value: maxArtifact.String(), Source: sourceDefault, Level: levelType}
		}
		if _, set := out["metadata_ttl"]; !set {
			out["metadata_ttl"] = EffectiveValue{Value: config.FormatDuration(ttl), Source: sourceDefault, Level: levelType}
		}
	}
	return out
}

func size(field func(config.Cache) *config.Size) func(config.Cache) (any, bool) {
	return func(c config.Cache) (any, bool) {
		if v := field(c); v != nil {
			return v.String(), true
		}
		return nil, false
	}
}

func duration(field func(config.Cache) *time.Duration) func(config.Cache) (any, bool) {
	return func(c config.Cache) (any, bool) {
		if v := field(c); v != nil {
			return config.FormatDuration(*v), true
		}
		return nil, false
	}
}
