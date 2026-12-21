// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"net/netip"
	"slices"
	"time"
)

// packageTypes are the words of the package path /<type>/<name>/ (docs/use/config-reference.md, Levels).
var packageTypes = []string{"go", "pypi", "npm", "oci", "cargo", "maven", "nuget", "rpm", "apt", "apk", "pacman"}

// typesWithCooldown have a publish time that the cooldown counts from (decision 0005). A cooldown key for another
// type stops the start: a key that does nothing would look like protection.
var typesWithCooldown = []string{"go", "pypi", "npm", "cargo", "maven", "nuget"}

// listedTypes keep the package lists of their repositories in memory, bounded by types.<type>.max_listed_packages.
var listedTypes = []string{"rpm", "apt", "apk", "pacman"}

// DefaultMaxListedPackages is the built-in types.<type>.max_listed_packages: about 180 MB of memory
// (docs/use/config-reference.md, Package types).
const DefaultMaxListedPackages = 600_000

// The range of types.<type>.max_listed_packages: one large repository fits in the lowest value, and the highest
// stays within the memory of a large server.
const (
	minListedPackages = 10_000
	maxListedPackages = 50_000_000
)

// DefaultMaxIndexPaths is the built-in types.apt.max_index_paths: the index folders that a node keeps per APT mirror
// and upstream. A mirror of Debian with three suites, four components, and two architectures has 24 Packages
// indexes; the default leaves room for many more, so that a client cannot push the indexes of others out.
const DefaultMaxIndexPaths = 1024

// The range of types.apt.max_index_paths.
const (
	minIndexPaths = 64
	maxIndexPaths = 100_000
)

// MaxIndexPaths returns types.<typ>.max_index_paths of s, or the default where the file does not set it.
func (s *Settings) MaxIndexPaths(typ string) int {
	if ts := s.Types[typ]; ts != nil && ts.MaxIndexPaths != nil {
		return *ts.MaxIndexPaths
	}
	return DefaultMaxIndexPaths
}

// MaxListedPackages returns types.<typ>.max_listed_packages of s, or the default where the file does not set it.
func (s *Settings) MaxListedPackages(typ string) int {
	if ts := s.Types[typ]; ts != nil && ts.MaxListedPackages != nil {
		return *ts.MaxListedPackages
	}
	return DefaultMaxListedPackages
}

// roles are the roles that oidc.role_map can name (docs/concepts/05-roles-and-auth.md).
var roles = []string{"reader", "developer", "security-admin", "admin"}

const (
	day = 24 * time.Hour
	// defaultCooldown is the built-in policy.cooldown (decision 0005). For [policy] it is the level above, which a
	// shorter cooldown needs a reason against.
	defaultCooldown = 3 * day
	kB              = Size(1000)
	mB              = 1000 * kB
	gB              = 1000 * mB
	miB             = Size(1 << 20)
)

// typeCache holds the built-in cache.max_artifact_size and cache.metadata_ttl of each package type, from the table
// "Defaults per package type" of docs/concepts/09-storage-and-cache.md, where each number has its source.
var typeCache = map[string]struct {
	maxArtifact Size
	ttl         time.Duration
}{
	"go":     {500 * miB, time.Minute},
	"pypi":   {1 * gB, 10 * time.Minute},
	"npm":    {500 * mB, 5 * time.Minute},
	"cargo":  {100 * mB, 10 * time.Minute},
	"maven":  {1 * gB, 10 * time.Minute},
	"nuget":  {300 * mB, 5 * time.Minute},
	"oci":    {10 * gB, 5 * time.Minute},
	"rpm":    {2 * gB, 2 * time.Minute},
	"apt":    {2 * gB, 2 * time.Minute},
	"apk":    {2 * gB, 2 * time.Minute},
	"pacman": {2 * gB, 2 * time.Minute},
}

// Defaults returns the built-in settings: what mirror runs with when there is no config file, and what a file with
// only version = 1 gives. The values are those of docs/use/config-reference.md; the ones that protect are listed in
// docs/concepts/03-security-defaults.md. Every call returns a new value.
func Defaults() *Settings {
	loopback := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	listener := func(port int) Listener {
		return Listener{Addresses: slices.Clone(loopback), Port: port, TLS: TLSMirrorCA}
	}
	web := func(port int) WebListener { return WebListener{Listener: listener(port), WebUI: true, API: true} }
	s := &Settings{
		Version:    1,
		Storage:    Storage{Dir: "mirror-data/storage"},
		Database:   Database{Path: "mirror-data/mirror.db", KeyFile: "mirror-data/database.key", MigrateAtStart: true},
		Repository: RepositoryListener{Listener: listener(6477)}, // decision 0038
		User:       web(5477),
		Admin:      web(4477),
		TLS:        TLS{Names: []string{"localhost", "127.0.0.1", "::1"}, CADir: "mirror-data/ca"},
		Log:        Log{Level: "info", Format: "text"},
		Metrics:    Metrics{Port: 20477, Addresses: slices.Clone(loopback)},
		Host:       Host{Service: "mirror"},
		API:        API{RateLimit: 20},
		Policy: Policy{
			Cooldown:            ptr(defaultCooldown),
			DryRun:              ptr(false),
			AllowMalwareRelease: ptr(false),
			ApproveOwnRequest:   ptr(false),
			// Decision 0071.
			ExemptionMaxLifetime: ptr(30 * day),
		},
		Types:   map[string]*TypeSettings{},
		Mirrors: map[string]*Mirror{},
		Cache: Cache{
			Mode:          "on",
			MaxSize:       ptr(50 * gB),
			MaxUnused:     ptr(90 * day),
			MinFreeDisk:   ptr(Percent(10)),
			StaleIfDown:   ptr(time.Duration(0)),
			ScrubInterval: ptr(7 * day),
			ScrubRate:     ptr(32 * mB),
		},
		OIDC: OIDC{Scopes: []string{"openid", "profile", "email"}, RoleClaim: "groups"},
		Auth: Auth{
			LocalAccounts:        true,
			TokenExpiry:          90 * day,
			TokenMaxExpiry:       365 * day,
			TokenRotationOverlap: 24 * time.Hour,
			MaxSessionAge:        12 * time.Hour,
			IdleTimeout:          30 * time.Minute,
			PasswordMinLength:    15,
		},
		// The starting value of docs/concepts/03-security-defaults.md: shorter than the cooldown, so a version that
		// leaves the cooldown was checked against feed data that covers its first 2 days.
		// The npm archive of the OSV export had 225 MB on 2026-12-19; the limit leaves room for its growth.
		Feed:   Feed{MaxAge: 24 * time.Hour, MaxArchiveSize: 1 << 30, MaxChangedRecords: 5000},
		Update: Update{Check: true},
		Alerts: Alerts{KeepEnded: 90 * day},
		origin: map[string]Pos{},
	}
	for _, t := range packageTypes {
		s.Types[t] = &TypeSettings{}
	}
	return s
}

// DefaultInstallScripts is the built-in policy.install_scripts of the package type npm: flagged, not blocked
// (docs/concepts/03-security-defaults.md).
const DefaultInstallScripts = "flag"

// TypeCacheDefaults returns the built-in cache.max_artifact_size and cache.metadata_ttl of a package type. They apply
// where no level of the file or the database sets the key. ok is false for a type that does not exist.
func TypeCacheDefaults(typ string) (maxArtifactSize Size, metadataTTL time.Duration, ok bool) {
	c, ok := typeCache[typ]
	return c.maxArtifact, c.ttl, ok
}

func ptr[T any](v T) *T { return &v }
