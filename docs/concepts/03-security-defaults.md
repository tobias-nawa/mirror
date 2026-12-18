# Security defaults

Every security setting of mirror with its default, the reason for it, and the source. This is the planned design: the
binary only prints its version today.

mirror starts with these defaults when there is no config file
([decision 0007](../decisions/0007-config-file-equal-to-web-ui.md)). The terms are defined in
`docs/concepts/01-overview.md`.

## Defaults

The column "Admin can change" has three values. "open" with a number points to an [open decision](#open-decisions).
"05" means that `docs/concepts/05-roles-and-auth.md` says whether the number is a setting.

| Value | Meaning |
|---|---|
| no | There is no setting that turns the rule off. |
| stricter only | There is a setting, and none of its values is weaker than the default. |
| yes | There is a setting, and an admin can choose a weaker value. The change is written to the audit log. |

Names in backticks such as `cache.mode` are working names. `docs/use/config-reference.md` owns the final key names.

| Setting | Default | Admin can change | Reason | Source |
|---|---|---|---|---|
| Login on the user port and the admin port, for the web UIs and the APIs | required, no anonymous access | open (1) | Every request, and every change of policy, users, or tokens, belongs to a user or a token. | [0008](../decisions/0008-teams-from-the-first-version.md) |
| Token on the repository port | required for every request except the bare health endpoint | open (1) | A machine without a token cannot read packages, fill the cache, or make mirror send requests to an upstream. | [0008](../decisions/0008-teams-from-the-first-version.md) |
| Address of the repository port | loopback | yes | Without a config file no port is reachable from the network. Serving other machines is a written choice. | [0019](../decisions/0019-tls-on-by-default.md) |
| Address of the user port | loopback | yes | The same as for the repository port: passwords and session cookies stay on the host until an admin opens the port. | [0015](../decisions/0015-three-ports.md), [0019](../decisions/0019-tls-on-by-default.md) |
| Address of the admin port | loopback | yes | Administration is not reachable from the network until an admin decides so. | [0015](../decisions/0015-three-ports.md) |
| TLS on every port | on, with a server certificate from the CA of mirror, on every address, loopback included, and also without a config file. mirror creates its certificate authority (CA) at the first start and shows the fingerprint of the CA certificate at the start. | yes, per port: a certificate and key of the operator, a reverse proxy in front of mirror that ends TLS, or plain HTTP. mirror logs a warning at every start and reload for each port in plain HTTP mode. | In plain HTTP mode tokens, passwords, and session cookies cross the network in clear text, the `go` command sends no credentials from `GOAUTH` or netrc, and a browser sends no `Secure` cookie to a host other than `localhost`. With TLS as the default, the setup that needs no setting is the safe one. | [0019](../decisions/0019-tls-on-by-default.md), [Go modules reference](https://go.dev/ref/mod#private-module-proxy-auth), [MDN, Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie) |
| Key of the CA of mirror | in a file that only the service user can read, outside the storage folder, like the database key; never returned by an API or written to a log | no | A client that trusts the CA trusts every certificate that its key signs. Whoever reads the key can pose as mirror, or as any other server, to those clients. | [0019](../decisions/0019-tls-on-by-default.md) |
| Certificate verification in the client settings that mirror shows | on in every one; the client gets the CA certificate to trust | no | A client that does not verify the certificate sends its token to whoever answers. | [0019](../decisions/0019-tls-on-by-default.md) |
| Proxy addresses that mirror trusts for the client address | none: the client address is the address of the connection | yes: an admin lists the addresses of the reverse proxy | A client cannot write an address of its choice into the audit log through a header. | [0019](../decisions/0019-tls-on-by-default.md) |
| Routes that change policy, mirrors, users, login settings, or the tokens of other users | on the admin port only | no | A package client, a stolen pull token, or a stolen admin password used on the user port cannot change a setting. | [0015](../decisions/0015-three-ports.md), [AGENTS.md](../../AGENTS.md#rules-that-are-never-negotiable) rule 5 |
| User web UI and user API | on, on the user port | stricter only: each can be turned off. A port with both off is not opened. | They offer what a reader or a developer may do and have no route that changes settings. | [0015](../decisions/0015-three-ports.md) |
| Admin web UI and admin API | on, on the admin port | stricter only: each can be turned off. A port with both off is not opened. | They are behind the login and the loopback address of the admin port. | [0015](../decisions/0015-three-ports.md), [0002](../decisions/0002-server-rendered-web-ui.md) |
| Bare health endpoint `/healthz` on the repository port and the user port | answers without a token and carries no information. Metrics and detailed health are on the admin port only. | no | A load balancer can see that mirror runs, and the answer tells an attacker nothing about versions, mirrors, or settings. | [0015](../decisions/0015-three-ports.md), `docs/concepts/06-architecture.md` |
| Token expiry | 90 days; 365 days at most | 05 | A forgotten or leaked token stops working by itself. | `docs/concepts/05-roles-and-auth.md` |
| Session lifetime and idle timeout | 12 hours after login; 30 minutes without a request | 05 | A stolen cookie has an end, and an unattended browser logs itself out. | `docs/concepts/05-roles-and-auth.md` |
| Session cookie flags | `Secure`, `HttpOnly`, `SameSite=Strict`, and the `__Host-` prefix, on every address | no, except on a port in plain HTTP mode, where `docs/concepts/05-roles-and-auth.md` says which flags are lost | The cookie is not sent over plain HTTP, cannot be read by a script, and is not sent on a request that another site started. | [0019](../decisions/0019-tls-on-by-default.md), `docs/concepts/05-roles-and-auth.md` |
| Password length of a local account | at least 15 characters | 05 | The password is the only factor of a local account. | `docs/concepts/05-roles-and-auth.md` |
| Failed logins | after 5 failures in a row the wait doubles from 30 seconds up to 1 hour; after 100 the password is disabled | 05 | Guessing a password online is slowed down and then stopped. | `docs/concepts/05-roles-and-auth.md` |
| Break-glass session | 1 hour at most, 15 minutes idle; every attempt raises an alert | 05 | The account that works without OIDC is not used for daily work, and a use nobody planned is seen. | `docs/concepts/05-roles-and-auth.md` |
| Cooldown | 3 days, see [cooldown per package type](#cooldown-per-package-type) | yes, per package type, per mirror, and per package. A package cooldown can be shorter or longer than the cooldown of its mirror; a shorter one needs a reason. | Most hijacked releases are found and removed within 3 days. A version held back that long never reaches a client. | [0005](../decisions/0005-default-cooldown.md), [0017](../decisions/0017-operators-set-their-policy.md) |
| Version with no publish time | blocked; only an exemption or an allow entry lifts the check | no | The publish time is optional in several protocols: `upload-time` in PyPI, `pubtime` in Cargo, `Time` in Go, `published` in NuGet. A version let through without one would skip the cooldown. | [0005](../decisions/0005-default-cooldown.md), [PEP 700](https://peps.python.org/pep-0700/), [Cargo registry index](https://doc.rust-lang.org/cargo/reference/registry-index.html), [Go modules reference](https://go.dev/ref/mod), [NuGet package metadata](https://learn.microsoft.com/en-us/nuget/api/registration-base-url-resource) |
| File with no hash in the upstream metadata | blocked | no | There is nothing to verify the file against. PyPI permits an empty `hashes` entry. | [AGENTS.md](../../AGENTS.md#rules-that-are-never-negotiable) rule 1, [PEP 691](https://peps.python.org/pep-0691/) |
| Hash check | before every serve, against the upstream metadata and the hash record | no | A corrupted or replaced file never leaves mirror. | [AGENTS.md](../../AGENTS.md#rules-that-are-never-negotiable) rule 1, [0011](../decisions/0011-local-cache-and-safety-rules.md) |
| Changed hash of a known version | blocked, with an alert; no exemption, no override in the web UI | no | A file replaced after publication, at the registry or on the way, has the same name and version and other content. | [0011](../decisions/0011-local-cache-and-safety-rules.md) |
| Version that the feed reports as malware (OSV entries with a `MAL` id) | blocked, also when it is already cached; the cached file goes to quarantine; no exemption | no | A package that is malicious from its first release can stay public longer than any cooldown. The report can arrive after the file was cached. | [OSV schema](https://ossf.github.io/osv-schema/), [OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages) |
| Maximum feed age | 24 hours (starting value) | yes | A version that the feed reports is served for at most this long after the report. 24 hours is shorter than the cooldown, so a version that leaves the cooldown was checked against feed data that covers at least its first 2 days. A shorter value stops every serve sooner when the feed is down. | [AGENTS.md](../../AGENTS.md#rules-that-are-never-negotiable) rule 2, `docs/concepts/04-policy-model.md` |
| Feed data missing or older than the maximum feed age | every version is blocked | no | A feed that was not read says nothing about a version, so mirror cannot treat the version as clean. | [AGENTS.md](../../AGENTS.md#rules-that-are-never-negotiable) rule 2 |
| Private namespaces | none declared; a declared one is never asked from an upstream | stricter only: an admin declares them. The rule for a declared one has no setting. | mirror cannot know which names are internal. Without the rule, an attacker who publishes a public package under an internal name gets it installed in place of the internal one. | [GitHub on npm substitution attacks](https://github.blog/security/supply-chain-security/avoiding-npm-substitution-attacks/) |
| Exemptions | none; each one names one exact version and has an owner, a reason, an expiry date, and an audit log entry. It lifts the publish time check and the cooldown, nothing else. | yes: an admin adds one. Its form has no setting. | A security fix must get through the cooldown. An exemption for a whole package or a version range would also let a later hijacked release through. | [0005](../decisions/0005-default-cooldown.md), [0017](../decisions/0017-operators-set-their-policy.md), `docs/concepts/04-policy-model.md` |
| Allow list | empty | yes: an admin adds an entry for a package or for one exact version. Every entry needs a reason. | An allow entry lifts the publish time check and the cooldown, and no other check. An entry for a whole package also lets a later hijacked release of it past the cooldown, so none exists until an admin writes one. The feed, the deny list, and the hash record still apply to it. | [0017](../decisions/0017-operators-set-their-policy.md), `docs/concepts/04-policy-model.md` |
| Install scripts (npm) | flagged, not blocked | stricter only: an admin can block flagged versions (`policy.install_scripts`) | The flag is what the metadata from the registry says (`hasInstallScript`), and the publisher writes that metadata, so the flag is a hint. npm also compiles a package that has a `binding.gyp` file and no install script, so a block on the flag stops packages that build at install and can still miss code that runs then. The cooldown and the feed apply to both. | [0021](../decisions/0021-archives-read-in-memory.md), [npm scripts](https://docs.npmjs.com/cli/v11/using-npm/scripts), [npm package metadata](https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md) |
| Dry run | off: a policy blocks from the moment it is saved | yes: an admin can turn it on globally, for a package type, or for a mirror | Dry run serves what the publish time check and the cooldown would block, so it is never the default. It changes no other check. It lets an admin watch a new cooldown before it stops builds. | [AGENTS.md](../../AGENTS.md#rules-that-are-never-negotiable) rule 2, `docs/concepts/04-policy-model.md` |
| Upstream scheme | HTTPS only | open (3) | Someone between mirror and the upstream cannot read credentials or change the metadata that carries the hashes. | [AGENTS.md](../../AGENTS.md#rules-that-are-never-negotiable) rule 4 |
| Upstream address | public addresses only; checked on the address mirror connects to, for the first request and for every redirect | open (3) | Metadata, a DNS answer, or a redirect cannot point mirror at a service inside the network. | [AGENTS.md](../../AGENTS.md#rules-that-are-never-negotiable) rule 4, [OWASP SSRF prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html), [RFC 6890](https://www.rfc-editor.org/rfc/rfc6890) |
| Upstream credentials after a redirect to another host | not sent | no | A redirect cannot make mirror hand a registry credential to another server. | [OCI distribution specification](https://github.com/opencontainers/distribution-spec/blob/main/spec.md) |
| Size and time limits for upstream responses | on for every request, values per package type | yes for the values. No setting turns the limits off. | An oversized or endless response cannot fill the disk or hold a connection open. | [AGENTS.md](../../AGENTS.md#rules-that-are-never-negotiable) rule 4, [0011](../decisions/0011-local-cache-and-safety-rules.md) |
| Archive contents | never extracted to disk, never executed. mirror reads inside an archive only in memory, as a stream, with fixed limits on the number of entries, the size of one entry, the total size after decompression, and the time. A file over a limit is blocked. | no | A crafted archive cannot write a file under a name of its choice, expand without bound, or run code on the host. What mirror reads inside is used for checks only; the client gets the stored file, byte for byte. | [0021](../decisions/0021-archives-read-in-memory.md), [AGENTS.md](../../AGENTS.md#rules-that-are-never-negotiable) rule 4 |
| File names in the store | the sha256 of the content, never built from upstream input | no | A crafted name cannot leave the storage directory or overwrite another file. | [0011](../decisions/0011-local-cache-and-safety-rules.md) |
| Cache (`cache.mode`) | `on` | stricter only: no mode skips a check | The mode decides whether a copy is kept. A file is verified in every mode. | [0011](../decisions/0011-local-cache-and-safety-rules.md) |
| Cache limits (`cache.max_size` and the other limits) | set in `docs/concepts/09-storage-and-cache.md` | stricter only | Eviction removes the blob and keeps the hash record. A limit changes how much disk is used. The checks stay the same. | [0011](../decisions/0011-local-cache-and-safety-rules.md) |
| Hash record after eviction | kept; a file fetched again must match it | no | Cleaning the cache gives an attacker no second "first time". | [0011](../decisions/0011-local-cache-and-safety-rules.md) |
| Stale metadata while an upstream is down (`cache.stale_if_down`) | off: metadata is not served after its lifetime ended | yes: an admin can allow it for at most 7 days | A stale version list can still offer a version that the upstream removed. | [AGENTS.md](../../AGENTS.md#rules-that-are-never-negotiable) rule 2, `docs/concepts/09-storage-and-cache.md` |
| Background check of stored files (`cache.scrub_interval`) | every stored file once in 7 days | yes for the interval, 1 to 30 days. No setting turns the check off. | Damage or a change in a file that nobody requests is found before the day the file is needed. | `docs/concepts/09-storage-and-cache.md` |
| Encryption of cached files | not decided | open (4) | A copy of the disk holds every cached file, also files from an upstream that needs credentials. | [open decisions](../decisions/README.md#open-decisions), `docs/concepts/09-storage-and-cache.md` |
| Audit log | append only; cleanup never removes an entry | no | After an incident the log says who pulled a version, also when someone wants to hide it. | [0011](../decisions/0011-local-cache-and-safety-rules.md), [0008](../decisions/0008-teams-from-the-first-version.md) |
| Audit log entry for a served file | written after the hash check and before the first byte is sent; if it cannot be written, the request fails | no | No file leaves mirror without a record of who got it. | `docs/concepts/09-storage-and-cache.md` |
| Database file | encrypted; the key is in a separate file that only the service user can read (mode 0600) | no | A copy of the database file, for example from a backup, cannot be read without the key file. | [0003](../decisions/0003-sqlite-encrypted-store.md) |
| Secrets in the database | each field encrypted again with AES-GCM; never returned by an API | no | Someone who reads the open database or calls an API still gets no upstream credential. | [0003](../decisions/0003-sqlite-encrypted-store.md), [AGENTS.md](../../AGENTS.md#rules-that-are-never-negotiable) rule 6 |
| Secrets in the config file | none: the file names a file path or an environment variable | no | A config file is copied, committed, and pasted into tickets. | [0007](../decisions/0007-config-file-equal-to-web-ui.md) |
| Secrets in logs, API responses, and error messages | never written | no | Logs and error messages travel further than the database. | [AGENTS.md](../../AGENTS.md#rules-that-are-never-negotiable) rule 6 |
| Broken config file or unreadable policy | mirror does not start and names the line and the reason | no | A config that is only partly read could run with a control missing. | [0007](../decisions/0007-config-file-equal-to-web-ui.md), [AGENTS.md](../../AGENTS.md#rules-that-are-never-negotiable) rule 2 |

## Cooldown per package type

An admin can change the cooldown per package type, per mirror, and per package
([decision 0005](../decisions/0005-default-cooldown.md),
[decision 0017](../decisions/0017-operators-set-their-policy.md)).

| Package type | Cooldown | Reason | Source |
|---|---|---|---|
| npm, PyPI, Cargo, Maven, NuGet | 3 days | Counted from the publish time the upstream gives. A version without one is blocked. | [0005](../decisions/0005-default-cooldown.md) |
| Go modules | 3 days, approximate | The Go modules reference documents `Time` in `.info` as the commit time, and the author of a commit sets it. A comment in the Go proposal for a cooldown says that the public proxy returns the time it first saw the version. Which of the two `proxy.golang.org` returns is not tested yet; the cooldown stays approximate until the Go adapter is tested against it. | [0005](../decisions/0005-default-cooldown.md), [Go modules reference](https://go.dev/ref/mod), [golang/go#76485](https://github.com/golang/go/issues/76485) |
| OCI | none | The distribution specification has no field for the time a tag was pushed. A tag can be moved to other content: in CVE-2025-30066 the version tags of a GitHub Action were pointed at a malicious commit. mirror records the digest a tag points to when it first sees the tag and raises an alert when the tag points to another digest later. What the client gets then is [open decision 5](#open-decisions). | [0005](../decisions/0005-default-cooldown.md), [OCI distribution specification](https://github.com/opencontainers/distribution-spec/blob/main/spec.md), [GHSA-mrrh-fwg8-r2c3](https://github.com/advisories/GHSA-mrrh-fwg8-r2c3) |
| Linux distribution packages | none | The client verifies the repository metadata as a whole: in APT the signed `InRelease` file holds the checksums of the index files, so removing one version breaks the check. mirror passes the metadata through unchanged and checks every package file against the checksum in it. The package manager keeps verifying the signatures. Serving the metadata of an earlier day is planned as an option and is off, because it also holds back security updates. | [0005](../decisions/0005-default-cooldown.md), [Debian repository format](https://wiki.debian.org/DebianRepository/Format) |

## How a default changes

A default is a row of the two tables above: the value and what an admin can change. Changing one in the project takes
three steps ([AGENTS.md](../../AGENTS.md#rules-that-are-never-negotiable) rule 3):

1. Open an issue that names the row, the new value, and the attack or failure the change is about.
2. The maintainer accepts the issue (label `accepted`).
3. One pull request changes the default, changes the row here, and adds a
   [decision record](../decisions/README.md). The record goes into the column "Source".

A rule with "no" gets a setting only through the same three steps.

On an installation, an admin changes a value in the config file or the admin web UI, within what the column "Admin
can change" says. That needs no issue and no record.

## Open decisions

These are for the maintainer to decide. The default in a row marked "open" holds for every option listed here. The
numbers stay as they are, because other documents cite them.

### 1. Can the login or the token be turned off?

| Option | Trade-off |
|---|---|
| a. No setting on any port | A closed test network still needs a token on every client. |
| b. A setting for the repository port only, off by default | A client without a token can read every cached package of that mirror, and the audit log names an address for such a pull, not a token. A fetch from an upstream still needs a token. |
| c. Settings for all three ports | With the login off, whoever reaches the admin port controls mirror, and no change belongs to a user. |

Recommendation: b, because [decision 0017](../decisions/0017-operators-set-their-policy.md) answers "may an admin
configure this" with a strict default and a setting, and who may read packages is a rule of the operator. The login on
the user port and the admin port gets no setting: every change must belong to a user or a token
([decision 0008](../decisions/0008-teams-from-the-first-version.md)).

### 2. TLS on the ports

Decided: [decision 0019](../decisions/0019-tls-on-by-default.md).

Open follow-up, not promised: limiting the CA certificate to the names of this mirror with name constraints. It has
to be tested with the real clients first.

### 3. Upstreams inside the network

Some upstreams are internal registries on a private address. The OIDC provider is the same case: the operator names
its host, and mirror allows that exact host on a private address, HTTPS only (`docs/concepts/06-architecture.md`).
That is the mechanism of option b.

| Option | Trade-off |
|---|---|
| a. Never: public addresses and HTTPS only | mirror cannot sit in front of an internal registry. |
| b. An admin names the exact host of such an upstream per mirror; HTTPS stays required | One more list that an admin can make too wide. |
| c. As b, and plain HTTP can be allowed for a named host | Credentials and metadata of that upstream cross the network unprotected. |

Recommendation: b, because the default stays "public only" and each internal host is a written entry. That is the
strict default and the setting that [decision 0017](../decisions/0017-operators-set-their-policy.md) asks for. Option
c is not policy: over plain HTTP someone on the way can change the metadata that carries the hashes, and no setting
may weaken the hash check.

### 4. Encryption of cached files

`docs/concepts/09-storage-and-cache.md` owns this decision and lists the options.

### 5. What a client gets when an OCI tag moved

| Option | Trade-off |
|---|---|
| a. The new digest, with an alert | The moved content reaches clients before anyone has read the alert. |
| b. The recorded digest, until an admin accepts the move | Tags that move by design, such as `latest`, wait for an admin on every update. |
| c. A block, until an admin accepts the move | Builds that use the tag stop. |

Recommendation: b as the default, and a setting per mirror that chooses a, because builds keep running on content
mirror already knows, and tags that move by design are a rule of the operator
([decision 0017](../decisions/0017-operators-set-their-policy.md)).

## Where the behavior is defined

This document states the default values only.

| Topic | Document |
|---|---|
| Terms | `docs/concepts/01-overview.md` |
| Order of the checks, inheritance of policies, allow list, exemptions, dry run, install scripts, and the feed | `docs/concepts/04-policy-model.md` |
| Roles, tokens, login, sessions, passwords, and who may add an exemption | `docs/concepts/05-roles-and-auth.md` |
| Cache settings and their values, cleanup, quarantine, the background check, and encryption of cached files | `docs/concepts/09-storage-and-cache.md` |
| The upstream client and the bare health endpoint | `docs/concepts/06-architecture.md` |
| Names of the config keys | `docs/use/config-reference.md` |
