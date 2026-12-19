// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/version"
)

// fuzzCase turns the fuzz arguments into layers and an input. Bits of flags switch the settings and facts on and
// off, so one corpus entry reaches every check.
type fuzzCase struct {
	pkg, version, denyPkg, denyVersion string
	flags                              uint64
	pubSeconds, feedSeconds, expSec    int64
	cooldownSec                        uint32
}

func (c fuzzCase) bit(n uint) bool { return c.flags&(1<<n) != 0 }

func (c fuzzCase) bits(n, width uint) uint64 { return c.flags >> n & (1<<width - 1) }

// normalizer picks one of the normalizers, or none, which Merge refuses.
func (c fuzzCase) normalizer() Normalizer {
	return []Normalizer{nil, NormalizeExact, NormalizeNPM, NormalizePyPI}[c.bits(24, 2)]
}

// versionKey is the version key of the package type of the normalizer: Go, npm, or PyPI. Without a normalizer
// Merge fails, whatever the key.
func (c fuzzCase) versionKey() VersionKey {
	return []VersionKey{version.SemVerKey, version.GoKey, version.SemVerKey, version.PEP440Key}[c.bits(24, 2)]
}

func (c fuzzCase) layers() Layers {
	now := exampleNow
	expires := now.Add(time.Duration(c.expSec) * time.Second)
	l := Layers{Global: DefaultGlobal()}
	l.Global.AllowMalwareRelease = c.bit(0)
	l.Type.Kind = TypeKind(c.bits(1, 2))
	if c.bit(28) {
		l.Type.Kind = TypeCargo
	}
	l.Type.Normalize = c.normalizer()
	l.Type.DenyKey, l.Type.ExactKey = c.versionKey(), c.versionKey()
	l.Type.Deny = []Entry{{Package: c.denyPkg, Version: c.denyVersion, Reason: "r"}}
	if c.bit(3) {
		l.Mirror.Allow = []Entry{{Package: c.pkg, Reason: "r"}}
	}
	grant := []Grant{{Package: c.pkg, Version: c.version, Owner: "o", Reason: "r", Expires: expires}}
	if c.bit(4) {
		l.Mirror.Exemptions = grant
	}
	if c.bit(5) {
		l.Mirror.MalwareReleases = grant
	}
	if c.bit(6) {
		d := time.Duration(c.cooldownSec) * time.Second
		l.Mirror.Cooldown = &d
	}
	if c.bit(7) {
		l.Mirror.DryRun = &DryRun{On: true, Until: expires, Never: c.bit(23), Reason: "r"}
	}
	l.Mirror.InstallScripts = InstallScripts(c.bits(8, 2))
	if c.bit(10) {
		l.Type.PrivateNamespaces = []string{c.denyPkg}
	}
	if c.bit(11) {
		l.Mirror.ServePrivateNamespaces = []string{c.denyPkg}
	}
	if c.bit(27) {
		l.Mirror.AllowExternalSources = &Opening{Reason: "r", Owner: "o"}
	}
	return l
}

func (c fuzzCase) input(p *Policy) Input {
	now := exampleNow
	return Input{
		Now: now,
		Confirmation: Confirmation{Held: !c.bit(12), Age: time.Duration(c.bits(13, 3)) * time.Second,
			MaxAge: DefaultConfirmationMaxAge},
		Policy: p,
		Feed:   Feed{Status: FeedStatus(c.bits(16, 2)), ReadAt: now.Add(-time.Duration(c.feedSeconds) * time.Second)},
		Version: Version{
			Package:        c.pkg,
			Version:        c.version,
			Published:      now.Add(-time.Duration(c.pubSeconds) * time.Second),
			PublishedKnown: !c.bit(18),
			Hash:           HashState(c.bits(19, 3)),
			InstallScript:  c.bit(22),
			// Bit 26: only npm and Cargo adapters set the fact, but the policy must block it on every type.
			ExternalSources: c.bit(26),
		},
	}
}

// denyMatches is a second reading of a deny entry, written apart from the code under test. The versions are keys.
// An entry version without "+" also names its variants: the version, "+", and more.
func denyMatches(entryPkg, entryVersion, pkg, version string) bool {
	if prefix, ok := strings.CutSuffix(entryPkg, "*"); ok {
		return entryVersion == "" && strings.HasPrefix(pkg, prefix)
	}
	base, _, _ := strings.Cut(version, "+")
	variant := !strings.Contains(entryVersion, "+") && base == entryVersion && version != base
	return entryPkg != "" && entryPkg == pkg && (entryVersion == "" || entryVersion == version || variant)
}

// checkServed fails when a served version is not in normalized form or is named by the deny entry after the
// normalizer of the package type ran on the entry.
func checkServed(t *testing.T, c fuzzCase, d Decision) {
	norm := c.normalizer()
	if got, err := norm(c.pkg); err != nil || got != c.pkg {
		t.Fatalf("served %q, which is not normalized: %+v", c.pkg, d)
	}
	entry, err := normalizeName(norm, c.denyPkg)
	if err != nil {
		t.Fatalf("served %q although the deny entry %q is refused: %+v", c.pkg, c.denyPkg, d)
	}
	key := c.versionKey()
	v, err := key(c.version)
	if err != nil {
		t.Fatalf("served %q, whose version %q has no key: %+v", c.pkg, c.version, d)
	}
	entryVersion := c.denyVersion
	if entryVersion != "" {
		if entryVersion, err = key(entryVersion); err != nil {
			t.Fatalf("served %q although the deny version %q has no key: %+v", c.pkg, c.denyVersion, d)
		}
	}
	if denyMatches(entry, entryVersion, c.pkg, v) {
		t.Fatalf("served %q %q, which the deny entry %q %q names: %+v", c.pkg, c.version, c.denyPkg,
			c.denyVersion, d)
	}
}

func FuzzDecide(f *testing.F) {
	f.Add("next", "16.5.2", "event-stream", "3.3.6", uint64(1<<24|0b0100_0000_0000_0000_0010), int64(234900),
		int64(3600), int64(86400), uint32(0))
	f.Add("event-stream", "3.3.6", "event-stream", "3.3.6", uint64(2<<24|0b0100_0000_0000_0001_0010), int64(1),
		int64(3600), int64(86400), uint32(0))
	f.Add("@acme/x", "1.0.0", "@acme/*", "", uint64(2<<24|0b0110_0000_1100_0000_0010), int64(9999999), int64(0),
		int64(-5), uint32(60))
	f.Add("chalk", "5.6.1", "x", "", uint64(3<<24|0b1000_0000_0000_0010_0000_1011_0011), int64(-30), int64(90000),
		int64(100), uint32(7))
	f.Add("event-stream", "3.3.6", "Event_Stream", "3.3.6", uint64(3<<24|0b0100), int64(400000), int64(60),
		int64(0), uint32(0))
	f.Add("requests", "1.0.0+Local", "requests", "1.0", uint64(3<<24|0b0100), int64(400000), int64(60),
		int64(0), uint32(0))
	f.Add("next", "16.5.2", "x", "", uint64(1<<26|1<<24|0b0100_0000_0000_0000_0010), int64(400000), int64(3600),
		int64(86400), uint32(0))
	f.Add("serde", "1.0.0", "x", "", uint64(1<<28|1<<27|1<<26|1<<24|0b0100_0000_0000_0000_0000), int64(400000),
		int64(3600), int64(86400), uint32(0))
	f.Fuzz(func(t *testing.T, pkg, version, denyPkg, denyVersion string, flags uint64, pubSeconds, feedSeconds,
		expSec int64, cooldownSec uint32,
	) {
		c := fuzzCase{pkg, version, denyPkg, denyVersion, flags, pubSeconds, feedSeconds, expSec, cooldownSec}
		p, _ := Merge(c.layers())
		in := c.input(p)
		d := Decide(in)
		if !slices.Contains(Codes(), d.Code) {
			t.Fatalf("code %q is not a reason code", d.Code)
		}
		wantAction := ActionBlock
		switch {
		case serveCodes[d.Code]:
			wantAction = ActionServe
		case d.Code == CodeNoQuorum:
			wantAction = ActionNone
		}
		if d.Action != wantAction {
			t.Fatalf("code %q with action %v", d.Code, d.Action)
		}
		if d.Action == ActionServe {
			checkServed(t, c, d)
			if in.Version.ExternalSources && !c.bit(27) {
				t.Fatalf("served a version with an external source that the mirror does not allow: %+v", d)
			}
		}
		if again := Decide(in); again != d {
			t.Fatalf("Decide is not deterministic: %+v, then %+v", d, again)
		}
	})
}

// TestDecideIgnoresOrder decides many inputs with a policy and with the same policy built from shuffled lists. The
// decision must not depend on the order of entries, namespaces, or package settings.
func TestDecideIgnoresOrder(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	l := richLayers()
	p, err := Merge(l)
	if err != nil {
		t.Fatal(err)
	}
	pkgs := []string{"next", "react", "@acme/x", "@acme/billing-client", "lodash", "left-pad", "event-stream"}
	versions := []string{"1.0.0", "3.3.6", "16.5.2"}
	for i := range 2000 {
		shuffled := richLayers()
		shuffleLayers(rng, &shuffled)
		q, err := Merge(shuffled)
		if err != nil {
			t.Fatal(err)
		}
		in := Input{
			Now:          exampleNow.Add(time.Duration(rng.IntN(10*24*3600)-5*24*3600) * time.Second),
			Confirmation: selfConfirmed,
			Policy:       p,
			Feed:         Feed{Status: FeedStatus(1 + rng.IntN(2)), ReadAt: exampleNow.Add(-time.Hour)},
			Version: Version{Package: pkgs[rng.IntN(len(pkgs))], Version: versions[rng.IntN(len(versions))],
				Published: exampleNow.Add(-time.Duration(rng.IntN(8*24)) * time.Hour), PublishedKnown: rng.IntN(5) > 0,
				Hash: HashMatch, InstallScript: rng.IntN(3) == 0},
		}
		want := Decide(in)
		in.Policy = q
		if got := Decide(in); got != want {
			t.Fatalf("case %d: shuffled lists give %+v, the original %+v", i, got, want)
		}
	}
}

func richLayers() Layers {
	exp := func(s string) time.Time { return at(s) }
	return Layers{
		Global: DefaultGlobal(),
		Type: TypeLayer{
			Kind:              TypeNPM,
			Normalize:         NormalizeNPM,
			DenyKey:           version.SemVerKey,
			ExactKey:          version.SemVerKey,
			PrivateNamespaces: []string{"@acme/*", "@acme/billing-*", "internal"},
			Deny: []Entry{
				{Package: "event-stream", Version: "3.3.6", Reason: "r"}, {Package: "evil*", Reason: "r"},
			},
			Allow: []Entry{{Package: "react", Reason: "r"}, {Package: "next", Version: "1.0.0", Reason: "r"}},
		},
		Mirror: MirrorLayer{
			Cooldown:       days(4),
			DryRun:         &DryRun{On: true, Until: exp("2026-12-19T00:00:00Z")},
			InstallScripts: ScriptsBlock,
			Deny: []Entry{
				{Package: "left-pad", Reason: "r"}, {Package: "react", Version: "3.3.6", Reason: "r"},
			},
			Allow:                  []Entry{{Package: "lodash", Version: "16.5.2", Reason: "r"}},
			ServePrivateNamespaces: []string{"@acme/billing-*", "@acme/*"},
			Exemptions: []Grant{
				{Package: "next", Version: "16.5.2", Owner: "o", Reason: "r", Expires: exp("2026-12-17T00:00:00Z")},
				{Package: "next", Version: "16.5.2", Owner: "o", Reason: "r", Expires: exp("2026-12-20T00:00:00Z")},
				{Package: "lodash", Version: "1.0.0", Owner: "o", Reason: "r", Expires: exp("2026-12-21T00:00:00Z")},
			},
		},
		Packages: []PackageLayer{
			{Package: "next", Cooldown: days(1)}, {Package: "lodash", Cooldown: days(6)}, {Package: "react"},
		},
	}
}

func shuffleLayers(rng *rand.Rand, l *Layers) {
	shuffle(rng, l.Type.PrivateNamespaces)
	shuffle(rng, l.Type.Deny)
	shuffle(rng, l.Type.Allow)
	shuffle(rng, l.Mirror.Deny)
	shuffle(rng, l.Mirror.Allow)
	shuffle(rng, l.Mirror.ServePrivateNamespaces)
	shuffle(rng, l.Mirror.Exemptions)
	shuffle(rng, l.Packages)
}

func shuffle[T any](rng *rand.Rand, s []T) {
	rng.Shuffle(len(s), func(i, j int) { s[i], s[j] = s[j], s[i] })
}
