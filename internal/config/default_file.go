// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

// DefaultFile is the file that `mirror config init` writes, the block "Default file" of
// docs/use/config-reference.md byte for byte. Only version is set; every other line shows the built-in default as a
// comment, so loading the file gives Defaults.
const DefaultFile = `# mirror config file, version 1.
#
# A commented line with a key shows the built-in default. Remove the "#" to set the value in this file.
# A value set in this file is read-only in the admin web UI. A value not set here can be changed there.
# Lines and blocks marked "example" have no default.
# A key that opens a strict default needs its own <key>_reason and <key>_owner next to it.
# Check a changed file with "mirror config check" and apply it with "mirror config reload".

version = 1

# The storage folder: cached files, downloads in progress, and quarantined files. Nothing else.
[storage]
# dir = "mirror-data/storage"

# The database is always encrypted. Database and key file are outside the storage folder.
# Back up the key file: without it the database cannot be read.
[database]
# path = "mirror-data/mirror.db"
# key_file = "mirror-data/database.key"
# true: mirror ignores every setting in the database, and this file is the whole truth. Users and tokens stay.
# ignore_settings = false
# false: mirror refuses to start while a migration of the database is pending. "mirror database migrate" applies it.
# migrate_at_start = true

# The repository port. Package clients fetch from it.
[repository]
# One listener per entry. "0.0.0.0" is every IPv4 address of the host, "::" every IPv6 address.
# addresses = ["127.0.0.1"]
# port = 6477
# TLS mode of this port:
#   "mirror-ca": mirror ends TLS with a certificate from its own CA (see [tls])
#   "certificate": mirror ends TLS with the two files below
#   "proxy": a reverse proxy ends TLS; only the addresses in trusted_proxies may connect
#   "off": plain HTTP; tokens and passwords cross the network in clear text, and mirror warns at every start
# tls = "mirror-ca"
# example: tls_cert_file = "/etc/mirror/tls/repository.crt"
# example: tls_key_file = "/etc/mirror/tls/repository.key"
# example: trusted_proxies = ["192.0.2.5"]

# The user port: user web UI and user API, for readers and developers. It changes no setting.
[user]
# addresses = ["127.0.0.1"]
# port = 5477
# tls = "mirror-ca"
# example: tls_cert_file = "/etc/mirror/tls/user.crt"
# example: tls_key_file = "/etc/mirror/tls/user.key"
# example: trusted_proxies = ["192.0.2.5"]
# The address of this port as a browser reaches it. A block message links to it.
# example: public_url = "https://mirror.example.com"
# false: the routes are not registered. With both false, the port stays closed.
# web_ui = true
# api = true

# The admin port: admin web UI and admin API. An address other than loopback opens administration to that network.
[admin]
# addresses = ["127.0.0.1"]
# port = 4477
# tls = "mirror-ca"
# example: tls_cert_file = "/etc/mirror/tls/admin.crt"
# example: tls_key_file = "/etc/mirror/tls/admin.key"
# example: trusted_proxies = ["192.0.2.5"]
# example: public_url = "https://mirror-admin.example.com"
# web_ui = true
# api = true

# The CA of mirror. It signs the server certificate of every port in the mode "mirror-ca".
# Give clients the file ca.crt from this folder ("mirror config ca" prints its path and fingerprint). Never ca.key.
[tls]
# The names and addresses under which clients reach mirror. They go into the server certificate.
# names = ["localhost", "127.0.0.1", "::1"]
# ca_dir = "mirror-data/ca"

[log]
# level = "info"
# format = "text"

# The metrics port, for a monitoring system. It always uses TLS and needs a token with the scope "metrics.read".
[metrics]
# enabled = false
# port = 20477
# addresses = ["127.0.0.1"]

# The local socket for the commands. Its folder and group decide who can operate mirror on this host.
[host]
# example: socket_dir = "/run/mirror"
# example: group = "mirror-operators"
# Windows only: the name of the service. It runs as NT SERVICE\<service>.
# service = "mirror"

# The API of the user port and the admin port: the requests per second that one API token may make on one node.
# Bursts of five times the rate are allowed; more requests get 429.
[api]
# rate_limit = 20

# Policy for every mirror. The same keys can be set per package type and per mirror, and the cooldown per package:
# tables [types.<type>.policy], [mirrors.<name>.policy], and [mirrors.<name>.packages."<package>".policy].
[policy]
# A version must have been public for this long before it is served. For oci: how long a moved tag keeps its old
# digest. Not used for rpm, apt, apk, pacman.
# A table that sets a shorter cooldown than the level above, or dry_run = true, needs a reason.
# cooldown = "3d"
# true: dry run. The policy records what it would block. A hash mismatch still blocks.
# A dry run needs its end in dry_run_until: from that time the policy blocks. "never" is a dry run without an end.
# dry_run = false
# example: dry_run_until = "2026-12-31T00:00:00Z"
# true: one exact version that the feed reports as malware can be released, see [[malware_releases]] below.
# allow_malware_release = false
# true: a security admin or an admin can approve an own request for an exemption. Each such approval raises an alert.
# approve_own_request = false
# The longest time from the approval of an exemption to its expiry, 1h to 365d.
# exemption_max_lifetime = "30d"

# Names that are internal. mirror never asks an upstream for them, except on the one mirror that names them in
# serve_private_namespaces.
[types.npm]
# example: private_namespaces = ["@example-corp/*"]

[types.npm.policy]
# "flag" marks packages with install scripts. "block" blocks them.
# install_scripts = "flag"

# The OCI mirror for a client that knows only a host, such as the Docker daemon. Empty: a path below /v2/ without
# a mirror name is refused.
[types.oci]
# example: default_mirror = "docker-hub"

# Cache limits. The same keys can be set per mirror in [mirrors.<name>.cache].
[cache]
# "on", "off" (store nothing, still verify), or "keep" (never evict).
# mode = "on"
# max_size = "50GB"
# Evict a file that was not served for this long.
# max_unused = "90d"
# Keep this share of the disk free.
# min_free_disk = "10%"
# Longest time to serve metadata past its lifetime while the upstream is down. "0": off.
# stale_if_down = "0"
# Read and check every stored file once in this time, at most this many bytes per second.
# scrub_interval = "7d"
# scrub_rate = "32MB"
# max_artifact_size and metadata_ttl: the default depends on the package type
# example: max_artifact_size = "2GB"
# example: metadata_ttl = "10m"

# Mirrors. There is none by default, so nothing is served until one is added here or in the admin web UI.
# Clients reach this one at /npm/npmjs/ on the repository port.
# example:
# [mirrors.npmjs]
# type = "npm"
# upstream = "https://registry.npmjs.org/"
# To let clients fetch from a mirror without a token, add "pull_without_token = true" to its table, with
# pull_without_token_reason and pull_without_token_owner.
# mirror then warns at every start when the mirror is served on an address that is not loopback.
#
# A PyPI mirror names the simple index, the URL that pip takes as --index-url, not the root of the host.
# example:
# [mirrors.pypi]
# type = "pypi"
# upstream = "https://pypi.org/simple/"
#
# A mirror for an upstream inside the network that needs a login. The secret is a reference, never the value.
# upstream_private_host names the one host that mirror may reach at a private address.
# The CA file is for a host with a certificate from an internal certificate authority.
# example:
# [mirrors.npm-internal]
# type = "npm"
# upstream = "https://npm.example.com/"
# upstream_private_host = "npm.example.com"
# upstream_private_host_reason = "our own registry inside the network"
# upstream_private_host_owner = "bob"
# upstream_ca_file = "/etc/mirror/tls/internal-ca.crt"
# upstream_auth = "bearer"
# upstream_secret = "file:/etc/mirror/secrets/npm-internal"
#
# The one mirror that serves a private namespace from its upstream. Every other mirror keeps blocking it.
# example:
# [mirrors.npm-internal.policy]
# serve_private_namespaces = ["@example-corp/*"]
# serve_private_namespaces_reason = "our own packages come from the internal registry"
# serve_private_namespaces_owner = "bob"

# Block a package, one version, or every name with a prefix ("example-*") in a mirror or in a package type.
# example:
# [[mirrors.npmjs.policy.deny]]
# package = "event-stream"
# version = "3.3.6"
# reason = "GHSA-mh6f-8j2x-4483"

# Lift the publish time check and the cooldown for one exact version. Every key is required.
# example:
# [[exemptions]]
# mirror = "npmjs"
# package = "undici"
# version = "8.14.1"
# owner = "alice"
# reason = "needed for the release of 2026-12-05"
# expires = "2026-12-07T00:00:00Z"

# Release one exact version that the feed reports as malware. Needs allow_malware_release = true in [policy].
# Every key is required, and each release raises an alert.
# example:
# [[malware_releases]]
# mirror = "npmjs"
# package = "example-tool"
# version = "1.4.2"
# owner = "alice"
# reason = "false report, confirmed by the feed"
# expires = "2026-12-22T00:00:00Z"

# Keep a package or a version in the cache.
# example:
# [[pins]]
# mirror = "npmjs"
# package = "left-pad"
# version = "1.3.0"

# Login and tokens.
[auth]
# local_accounts = true
# A new token expires after this time unless it gets its own expiry.
# token_expiry = "90d"
# No token can get a longer expiry than this.
# token_max_expiry = "365d"
# A rotated token still works for this long.
# token_rotation_overlap = "24h"
# A session ends this long after the login, and after this time without a request.
# max_session_age = "12h"
# idle_timeout = "30m"
# The shortest password of a local account.
# password_min_length = 15

# The malware feed. With older feed data, a version that the feed does not list is blocked.
[feed]
# max_age = "24h"
# The first update of a package type downloads its whole archive, at most this large.
# max_archive_size = "1GiB"
# An update that finds more changed records than this downloads the archive again.
# max_changed_records = 5000

# mirror asks once a day whether a new version exists and reports it. It never installs one.
[update]
# check = true

# An alert that ended is kept this long, then deleted. Its audit log entries stay.
[alerts]
# keep_ended = "90d"

# Login through an identity provider. Needs public_url in [user] and [admin] and one entry in the role map.
# Roles: "reader", "developer", "security-admin", "admin".
# example:
# [oidc]
# issuer = "https://login.example.com/"
# client_id = "mirror"
# client_secret = "env:MIRROR_OIDC_CLIENT_SECRET"
# scopes = ["openid", "profile", "email"]
# role_claim = "groups"
#
# [oidc.role_map]
# "mirror-admins" = "admin"
# "mirror-security" = "security-admin"
`
