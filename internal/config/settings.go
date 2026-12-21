// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"net/netip"
	"time"
)

// Settings are the settings of one config file, with the built-in defaults where the file sets nothing
// (docs/use/config-reference.md). The tag "key" names the key in the file. Settings hold no secret: a secret is a
// SecretRef, the name of a file or an environment variable.
//
// A pointer, an empty string, or an empty list in a level of [policy] or [cache] below the global one means that the
// level does not set the key, and the level above applies (docs/concepts/04-policy-model.md).
type Settings struct {
	Version         int                      `key:"version"`
	Storage         Storage                  `key:"storage"`
	Database        Database                 `key:"database"`
	Repository      RepositoryListener       `key:"repository"`
	User            WebListener              `key:"user"`
	Admin           WebListener              `key:"admin"`
	TLS             TLS                      `key:"tls"`
	Log             Log                      `key:"log"`
	Metrics         Metrics                  `key:"metrics"`
	Host            Host                     `key:"host"`
	API             API                      `key:"api"`
	Policy          Policy                   `key:"policy"`
	Types           map[string]*TypeSettings `key:"types"`
	Mirrors         map[string]*Mirror       `key:"mirrors"`
	Cache           Cache                    `key:"cache"`
	Exemptions      []Exemption              `key:"exemptions"`
	MalwareReleases []Exemption              `key:"malware_releases"`
	Pins            []Pin                    `key:"pins"`
	OIDC            OIDC                     `key:"oidc"`
	Auth            Auth                     `key:"auth"`
	Feed            Feed                     `key:"feed"`
	Update          Update                   `key:"update"`
	Alerts          Alerts                   `key:"alerts"`

	file   string
	origin map[string]Pos  // every key the file sets, with the position of its value
	stored map[string]bool // every key that a setting of the database sets (LoadStored)
	// storedNS holds the private namespaces that only the database declares, by package type.
	storedNS map[string]map[string]bool
	warnings ErrorList // found while loading; Warnings adds the ones that depend on the time
}

// Storage is the table [storage].
type Storage struct {
	Dir string `key:"dir" kind:"path"`
}

// Database is the table [database].
type Database struct {
	Path           string `key:"path" kind:"path"`
	KeyFile        string `key:"key_file" kind:"path"`
	IgnoreSettings bool   `key:"ignore_settings"`
	MigrateAtStart bool   `key:"migrate_at_start"`
}

// TLSMode is how a port ends TLS (decision 0019).
type TLSMode string

// The TLS modes of a port.
const (
	TLSMirrorCA    TLSMode = "mirror-ca"
	TLSCertificate TLSMode = "certificate"
	TLSProxy       TLSMode = "proxy"
	TLSOff         TLSMode = "off"
)

// Listener holds the keys that the repository port, the user port, and the admin port share.
type Listener struct {
	Addresses      []netip.Addr   `key:"addresses"`
	Port           int            `key:"port"`
	TLS            TLSMode        `key:"tls"`
	TLSCertFile    string         `key:"tls_cert_file" kind:"path"`
	TLSKeyFile     string         `key:"tls_key_file" kind:"path"`
	TrustedProxies []netip.Prefix `key:"trusted_proxies"` // an address is stored as a prefix of its full length
}

// RepositoryListener is the repository port: a Listener with the address that package clients use.
type RepositoryListener struct {
	Listener
	// PublicURL is repository.public_url as the file sets it. RepositoryURL gives the address in force.
	PublicURL string `key:"public_url"`
}

// WebListener is the user port or the admin port: a Listener with a web UI and an API.
type WebListener struct {
	Listener
	PublicURL string `key:"public_url"`
	WebUI     bool   `key:"web_ui"`
	API       bool   `key:"api"`
}

// Opened reports whether the port has a listener: a port with web_ui and api both false is not opened.
func (w *WebListener) Opened() bool { return w.WebUI || w.API }

// TLS is the table [tls], the CA of mirror.
type TLS struct {
	Names []string `key:"names"`
	CADir string   `key:"ca_dir" kind:"path"`
}

// Log is the table [log].
type Log struct {
	Level  string `key:"level"`
	Format string `key:"format"`
}

// Metrics is the table [metrics].
type Metrics struct {
	Enabled   bool         `key:"enabled"`
	Port      int          `key:"port"`
	Addresses []netip.Addr `key:"addresses"`
}

// Host is the table [host]: the local socket through which commands reach the running mirror
// (docs/concepts/11-host-operation.md).
type Host struct {
	// SocketDir is the socket folder. Empty means not set: mirror-data/run below the working directory.
	SocketDir string `key:"socket_dir" kind:"path"`
	// Group is the group of the operating system whose members may open the socket: a name, a number, or a SID.
	// Empty means only the service user.
	Group string `key:"group"`
	// Service is the name of the Windows service; the service runs as NT SERVICE\<Service>.
	Service string `key:"service"`
}

// DefaultSocketDir is the socket folder below the working directory when host.socket_dir is not set.
const DefaultSocketDir = "mirror-data/run"

// API is the table [api]: the one key of the user API and the admin API (docs/concepts/08-api.md, "Limits").
type API struct {
	// RateLimit is the requests per second that one API token may make on one node; the burst is five times it.
	RateLimit int `key:"rate_limit"`
}

// Policy is a [policy] table at one level. The level decides which keys it may hold. A key that opens a strict
// default has its own reason and owner next to it (decision 0029); they are set exactly when the key opens it.
type Policy struct {
	Cooldown                     *time.Duration `key:"cooldown"`
	DryRun                       *bool          `key:"dry_run"`
	DryRunUntil                  *DryRunEnd     `key:"dry_run_until"`
	DryRunUntilReason            string         `key:"dry_run_until_reason"`
	DryRunUntilOwner             string         `key:"dry_run_until_owner"`
	InstallScripts               string         `key:"install_scripts"`
	Reason                       string         `key:"reason"`
	Allow                        []Rule         `key:"allow"`
	Deny                         []Rule         `key:"deny"`
	ServePrivateNamespaces       []string       `key:"serve_private_namespaces"`
	ServePrivateNamespacesReason string         `key:"serve_private_namespaces_reason"`
	ServePrivateNamespacesOwner  string         `key:"serve_private_namespaces_owner"`
	AllowMalwareRelease          *bool          `key:"allow_malware_release"`
	AllowMalwareReleaseReason    string         `key:"allow_malware_release_reason"`
	AllowMalwareReleaseOwner     string         `key:"allow_malware_release_owner"`
	ApproveOwnRequest            *bool          `key:"approve_own_request"`
	ApproveOwnRequestReason      string         `key:"approve_own_request_reason"`
	ApproveOwnRequestOwner       string         `key:"approve_own_request_owner"`
	// ExemptionMaxLifetime is the longest time from the approval of an exemption to its expiry (decision 0071).
	ExemptionMaxLifetime *time.Duration `key:"exemption_max_lifetime"`
	// ExternalSources is "block" or "allow" on a mirror of npm or Cargo (decision 0044), and empty elsewhere.
	ExternalSources       string `key:"external_sources"`
	ExternalSourcesReason string `key:"external_sources_reason"`
	ExternalSourcesOwner  string `key:"external_sources_owner"`
}

// DryRunEnd is the value of policy.dry_run_until: a time, or Never for a dry run without an end.
type DryRunEnd struct {
	Never bool
	Time  time.Time
}

// Rule is an allow or a deny entry. In a deny entry, Package may be a prefix that ends in "*".
type Rule struct {
	Package string `key:"package"`
	Version string `key:"version"`
	Reason  string `key:"reason"`
	pos     Pos
}

// TypeSettings is the table [types.<type>].
type TypeSettings struct {
	PrivateNamespaces []string `key:"private_namespaces" kind:"entries"`
	// DefaultMirror is types.oci.default_mirror: the OCI mirror of a path below /v2/ whose first segment is no
	// mirror, for a client that knows only a host (decision 0079). Empty: such a path is refused.
	DefaultMirror string `key:"default_mirror"`
	Policy        Policy `key:"policy"`
	Cache         Cache  `key:"cache"`
	// MaxListBytes bounds the memory of the package lists that a node keeps for a distribution type; nil means
	// DefaultMaxListBytes.
	MaxListBytes *Size `key:"max_list_bytes"`
}

// Mirror is the table [mirrors.<name>].
type Mirror struct {
	Type                      string    `key:"type"`
	Upstream                  string    `key:"upstream"`
	UpstreamAuth              string    `key:"upstream_auth"`
	UpstreamUser              string    `key:"upstream_user"`
	UpstreamSecret            SecretRef `key:"upstream_secret"`
	UpstreamPrivateHost       string    `key:"upstream_private_host"`
	UpstreamPrivateHostReason string    `key:"upstream_private_host_reason"`
	UpstreamPrivateHostOwner  string    `key:"upstream_private_host_owner"`
	UpstreamCAFile            string    `key:"upstream_ca_file" kind:"path"`
	UpstreamPlainHTTP         bool      `key:"upstream_plain_http"`
	UpstreamPlainHTTPReason   string    `key:"upstream_plain_http_reason"`
	UpstreamPlainHTTPOwner    string    `key:"upstream_plain_http_owner"`
	// UpstreamFileHosts are hosts besides the host of Upstream from which mirror fetches the files that the
	// metadata names, over https (decision 0045).
	UpstreamFileHosts       []string `key:"upstream_file_hosts"`
	UpstreamFileHostsReason string   `key:"upstream_file_hosts_reason"`
	UpstreamFileHostsOwner  string   `key:"upstream_file_hosts_owner"`
	// UpstreamTokenServers are hosts besides the token servers the adapter names that may answer a Bearer
	// challenge of an oci upstream with a token, over https (decision 0079).
	UpstreamTokenServers       []string `key:"upstream_token_servers"`
	UpstreamTokenServersReason string   `key:"upstream_token_servers_reason"`
	UpstreamTokenServersOwner  string   `key:"upstream_token_servers_owner"`
	PullWithoutToken           bool     `key:"pull_without_token"`
	PullWithoutTokenReason     string   `key:"pull_without_token_reason"`
	PullWithoutTokenOwner      string   `key:"pull_without_token_owner"`
	Policy                     Policy   `key:"policy"`
	Cache                      Cache    `key:"cache"`
	// Packages holds packages."<name>".policy of each package.
	Packages map[string]*Policy `key:"packages" sub:"policy"`
	// Database is set for a mirror that the admin API added: the database holds it, and the file sets none of its
	// keys. No key of the file sets it.
	Database bool
	// UpstreamCAPEM are the certificates of upstream_ca_pem, which only the admin API sets and the database holds:
	// no API field is ever read as a path on the host (docs/concepts/08-api.md). No key of the file sets it.
	UpstreamCAPEM string
}

// Size is a number of bytes.
type Size int64

// Percent is a share of the volume, from 0 to 99.
type Percent int

// Cache is a [cache] table at one level.
type Cache struct {
	Mode            string         `key:"mode"`
	MaxSize         *Size          `key:"max_size"`
	MaxUnused       *time.Duration `key:"max_unused"`
	MinFreeDisk     *Percent       `key:"min_free_disk"`
	MaxArtifactSize *Size          `key:"max_artifact_size"`
	MetadataTTL     *time.Duration `key:"metadata_ttl"`
	StaleIfDown     *time.Duration `key:"stale_if_down"`
	ScrubInterval   *time.Duration `key:"scrub_interval"`
	ScrubRate       *Size          `key:"scrub_rate"`
}

// Exemption is an [[exemptions]] or a [[malware_releases]] entry: one exact version on one mirror.
type Exemption struct {
	Mirror  string    `key:"mirror"`
	Package string    `key:"package"`
	Version string    `key:"version"`
	Owner   string    `key:"owner"`
	Reason  string    `key:"reason"`
	Expires time.Time `key:"expires"`
	pos     Pos
}

// Pin is a [[pins]] entry. An empty Version pins every cached version.
type Pin struct {
	Mirror  string `key:"mirror"`
	Package string `key:"package"`
	Version string `key:"version"`
}

// OIDC is the table [oidc]. Login through OIDC is off while Issuer is empty.
type OIDC struct {
	Issuer            string            `key:"issuer"`
	ClientID          string            `key:"client_id"`
	ClientSecret      SecretRef         `key:"client_secret"`
	Scopes            []string          `key:"scopes"`
	RoleClaim         string            `key:"role_claim"`
	RoleMap           map[string]string `key:"role_map"`
	PrivateHost       string            `key:"private_host"`
	PrivateHostReason string            `key:"private_host_reason"`
	PrivateHostOwner  string            `key:"private_host_owner"`
	CAFile            string            `key:"ca_file" kind:"path"`
}

// Auth is the table [auth].
type Auth struct {
	LocalAccounts        bool          `key:"local_accounts"`
	TokenExpiry          time.Duration `key:"token_expiry"`
	TokenMaxExpiry       time.Duration `key:"token_max_expiry"`
	TokenRotationOverlap time.Duration `key:"token_rotation_overlap"`
	MaxSessionAge        time.Duration `key:"max_session_age"`
	IdleTimeout          time.Duration `key:"idle_timeout"`
	PasswordMinLength    int           `key:"password_min_length"`
}

// Feed is the table [feed].
type Feed struct {
	MaxAge time.Duration `key:"max_age"`
	// MaxArchiveSize bounds the archive of one package type that the first update downloads.
	MaxArchiveSize Size `key:"max_archive_size"`
	// MaxChangedRecords is the most changed records an update fetches one by one; with more, it downloads the
	// archive of the package type again.
	MaxChangedRecords int `key:"max_changed_records"`
}

// Update is the table [update].
type Update struct {
	Check bool `key:"check"`
}

// Alerts is the table [alerts].
type Alerts struct {
	// KeepEnded is how long an alert is kept after it ended; its audit log entries stay.
	KeepEnded time.Duration `key:"keep_ended"`
}

// FromFile reports whether the file sets the key, named by its path such as "policy.cooldown" or
// `mirrors.npmjs.packages."left-pad".policy.cooldown`. A key the file does not set has its default.
func (s *Settings) FromFile(key string) bool {
	_, ok := s.origin[key]
	return ok
}

// FromDatabase reports whether a setting of the database sets the key (LoadStored), named by its path as FromFile
// names it.
func (s *Settings) FromDatabase(key string) bool { return s.stored[key] }
