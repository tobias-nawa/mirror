# Architecture

Which package owns what, which package may import which, and where each control acts on a request. This page describes
the planned design; today the binary only prints its version.

The terms are defined in `docs/concepts/01-overview.md`. On this page, the core is `internal/service`.

## Packages

All server code is under `internal/`. `cmd/mirror` holds `main` and the command line: `mirror serve` loads the
config, builds every package, gives each one its settings, and starts the servers. Every other command that needs
the running mirror, and the terminal UI, is a client of it through the local socket
([decision 0034](../decisions/0034-local-socket-for-commands.md)).

| Package | Owns | Must not |
|---|---|---|
| `fileperm` | the check that a private file, such as a key file, the database file, or a secret file, is open to the user mirror runs as only: the file mode and the owner on Linux and macOS, the owner and the access control list on Windows ([decision 0025](../decisions/0025-windows-acl-with-x-sys.md)); creating such a file | take a path for the check: it checks an open file, so the file cannot be swapped between the check and the read |
| `safetext` | the rules for text that the audit log takes: length, UTF-8, no token, no control or format character | depend on another package: the config check, the name rules of `auth`, and the audit log apply the same rules through it |
| `config` | reading and checking the config file, the built-in defaults | read the database, open a connection, print the value of a secret |
| `store` | the database: schema, every query, encryption of secret fields; the migration files inside the binary, the table of applied migrations, and the backup before a migration ([decision 0030](../decisions/0030-migrations-at-start-after-a-backup.md)) | offer a way to change or delete an audit entry |
| `blob` | the storage folder (`storage.dir`): files named by the sha256 of their content, temporary file, hash, rename, check before every read, eviction, quarantine | take a file name or a path from a caller |
| `upstream` | every outbound connection, to upstreams, the feed, and the OIDC provider: the SSRF-safe HTTP client, HTTPS and public addresses only unless an admin named the exact host (`mirrors.<name>.upstream_private_host`, `oidc.private_host`; [decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)), address check on each connection and redirect, size and time limits, attaching upstream credentials | parse package metadata, or send a credential to a host other than the one it belongs to |
| `archive` | reading inside an upstream archive and decompressing upstream data: in memory, as a stream, with fixed limits on the number of entries, the size of one entry, the total size after decompression, and the time ([decision 0021](../decisions/0021-archives-read-in-memory.md)) | write a file, build a path or a command from an entry name, hand what it read to a client |
| `version` | the version rules of the package types: the PEP 440 key and normal form of PyPI, the SemVer key of npm, the canonical version of Go modules, the `epoch:version-release` key of RPM | do I/O, import a package of mirror |
| `policy` | the decision for one version: serve or block, with the reason | do I/O, read the clock, import a package of mirror other than `version` |
| `ecosystem` | the adapter interface and the types of a package request | know a single package type |
| `ecosystem/<type>` | one adapter each: `gomod`, `pypi`, `npm`, `oci`, `cargo`, `maven`, `nuget` | open a connection, write a file, decide policy |
| `ecosystem/distro` | what the Linux distribution formats share: signed metadata passed through, the list of files and checksums | the same as an adapter |
| `ecosystem/distro/<format>` | one adapter each: `rpm`, `apt`, `apk`, `pacman` | the same as an adapter |
| `audit` | the audit log: the event types and the one function that appends | change or remove an event, record a secret |
| `alerts` | the alert state of [alerts and metrics](12-alerts-and-metrics.md): raising, folding, clearing, and deleting alerts, the acknowledgment by a person ([decision 0051](../decisions/0051-alerts-are-acknowledged-by-a-person.md)), and the reads of the status and the admin API. Each change writes its audit log entry in the transaction that changes the alert. | send an alert anywhere ([decision 0052](../decisions/0052-mirror-sends-no-alert-itself.md)); write a field of the subject to the log; take an acknowledgment from a token |
| `command` | the changes to agreed state: one command per kind of change, with a kind, a version, and every input that could differ between nodes; the one apply function (see [Agreed state and node state](#agreed-state-and-node-state)) | read the clock, a random number, or a setting of the node; depend on the order of a map; skip a command of an unknown kind |
| `cluster` | planned: the connections between the nodes of a cluster, with the listener and the dialer of the cluster port ([decision 0033](../decisions/0033-cluster-with-a-quorum-and-own-consensus-code.md)). Issue #110 defines it. A single node opens neither. | write an agreed table: it hands a command to the apply function; reach an upstream; answer a client |
| `feed` | fetching the malware feed, and the answer to "is this version reported". It reads the `all.zip` archive of the export from a private temp file with `archive/zip`, within limits ([decision 0046](../decisions/0046-malware-feed-archive-on-disk.md)) | decide: it reports, `policy` decides; write an archive entry to disk |
| `gosumdb` | reading the Go checksum database for the Go adapter: the pinned keys, the signature checks, the inclusion and consistency proofs, and the latest verified tree head and the verified answers in the database ([decision 0042](../decisions/0042-go-checksum-database.md)). It links `sumdb`, `sumdb/note`, `sumdb/tlog`, `module`, and `semver` of `golang.org/x/mod` | return a record before every check passed; write text of the database or a module path to the log |
| `release` | the checks of a release of mirror ([updates](15-updates.md)): the SSH signatures of the release manifest and the release timestamp against the keys inside the binary, the strict parsers of both files, the order of the checks, and the rules of which manifest counts; the keys are placeholders that refuse every release until issue #46 sets them | do I/O, read the clock, import a package of mirror |
| `auth` | users, password hashes, roles, tokens, sessions, OIDC login: who is calling and what may they do | register a route, keep a password or a token readable |
| `service` | the core: the package request; the steps every operation runs (who is calling, permission, input check, one command with its audit log entry); the background jobs (feed update, cache cleanup, check of stored files); applying a reloaded config. It alone calls `auth`. Only it, `alerts`, and the apply function write the audit log. | render HTML or JSON, name a concrete adapter, change agreed state without a command |
| `service/user` | the user operations: see mirrors, packages, versions, and decisions with their reasons; the client setup; one's own tokens, password, and sessions; ask for an exemption | change policy, mirrors, users, login settings, or the tokens of another user |
| `service/exemptions` | the operations on exemptions and the requests for them, for `service/user` and `service/admin`: ask, withdraw, approve, reject, grant, shorten, revoke, and the lists. They run in the frame of `service`: its check of the caller, its change with the audit log entry in one transaction, and its problems | approve a request of the caller while `policy.approve_own_request` is off; write an exemption of the config file |
| `service/pins` | the operations on pins for `service/admin`: list, add, and remove, in the frame of `service` | pin on a mirror whose `cache.mode` is `off`; write a pin of the config file |
| `service/settings` | the operations on the settings and the private namespaces for `service/admin`, in the frame of `service`; a change takes effect through the reload path of the node | change a key that the config file sets, a start setting, a path, or a secret; put settings in force that a rule of the config reference refuses |
| `service/mirrors` | the operations on mirrors for `service/user` and `service/admin`: list, read, add, change, and remove a mirror, its keys, and the client setup; a removal takes what belongs to the mirror alone. A mirror added through the API is stored in the settings of the database and checked by the rules of the config file; it runs in the frame of `service` | change a mirror of the config file; take a path on the host or a secret reference from a request |
| `service/admin` | the admin operations: every change of policy, mirrors, users, login settings, or the tokens of other users; approving an exemption; detailed health and the status with the active alerts ([decision 0039](../decisions/0039-alerts-through-a-status-endpoint-and-metrics.md)) | run a change outside the steps of the core |
| `certs` | the CA of mirror: the CA key, the CA certificate, and the server certificate it issues and renews, with the names the operator sets in `tls.names` ([decision 0019](../decisions/0019-tls-on-by-default.md)); the CA certificate may sign only for the names of `tls.names` at its creation ([decision 0073](../decisions/0073-ca-limited-to-the-names-it-serves.md)) | open a connection, hand the CA key to a caller |
| `metrics` | the numbers mirror counts, their output in the OpenMetrics text format, the one route of the metrics port, and the interface with the one function through which that route has a token checked ([decision 0039](../decisions/0039-alerts-through-a-status-endpoint-and-metrics.md)) | use a label value outside the sets the code fixes, such as a package, a user, a token, a client address, or a mirror name ([decision 0053](../decisions/0053-metric-labels-from-fixed-sets.md)); import a package of mirror |
| `server` | one HTTP server per port, the metrics port included: listener, address, the TLS mode of the port (`<port>.tls`), the client address from a trusted reverse proxy (`<port>.trusted_proxies`), limits and timeouts, the bare routes `/livez` and `/readyz`. The local socket: its listener, the check of the rights on its folder, and the operating system user of the caller ([decision 0034](../decisions/0034-local-socket-for-commands.md)). | know a route other than the two bare routes, read the CA key, open a connection |
| `repoapi` | the routes of the repository port, and the interface with the one function through which it reaches the core | change a setting, import any package but `ecosystem` |
| `web` | what both web UIs share: layout templates, embedded static files, rendering | register a route, call an operation |
| `apihttp` | what the user API and the admin API share: the router with its answers for an unknown path, a wrong method, a cross-origin request, and a panic; the writers of JSON and of problem details; the steps of one call ([decision 0069](../decisions/0069-shared-http-package-for-both-apis.md)) | call an operation, check a token, hold the table of problem codes |
| `i18n` | the translated text of the two web UIs and the terminal UI: one XLIFF file per language inside the binary, read at start; English is the source and the fallback ([decision 0028](../decisions/0028-web-ui-languages.md), [decision 0035](../decisions/0035-terminal-ui-with-own-code.md)) | translate the output of commands, logs, API errors, or reason codes |
| `hostcall` | the calls on the local socket: their format, which is internal, and the client that the command line and the terminal UI use | open the database, dial anything but the local socket |
| `tui` | the terminal UI ([decision 0035](../decisions/0035-terminal-ui-with-own-code.md)): a page is a function from state to lines; drawing, layout, and key handling; raw input and the size of the terminal through `golang.org/x/term` | reach mirror by any way but `hostcall`; draw text from outside mirror before its control sequences are removed |
| `userapi` | the routes of the user API | hold logic: one route calls one operation of `service/user` |
| `userweb` | the pages of the user web UI | hold logic, or build HTML outside `html/template` |
| `adminapi` | the routes of the admin API under `/api/v1`, detailed health, the status endpoint with the active alerts | hold logic: one route calls one operation of `service/admin` |
| `hostapi` | the server side of the local socket: one call runs one operation of `service/admin`, with the operator of the host as the caller | hold logic, check a token, listen on a port |
| `adminweb` | the pages of the admin web UI | the same as `userweb` |
| `installer` | `mirror install` and `mirror uninstall`: the plan of the steps for each system, the dry run, the service definitions, the accounts and folders of the service, and the report of `mirror serve` to the service manager of Windows ([decision 0078](../decisions/0078-service-setup-per-system.md)). It is the one package that runs programs, through `os/exec` | run a program through a shell, by a relative path, or with an argument from outside the binary; overwrite a config file or a key; delete data without `--purge` |

### Security headers of the web UIs

`web` sets these headers on every answer of a web UI: a page, a redirect, a static file, a 404, and the refusal of a
request from another origin.

| Header | Value | Why |
|---|---|---|
| `Content-Security-Policy` | `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'` | no inline script or style and no source outside the port, so an injected tag runs nothing; a form posts to the port only; no other site frames a page |
| `X-Content-Type-Options` | `nosniff` | a browser reads an answer only as its stated type |
| `X-Frame-Options` | `DENY` | the same as `frame-ancestors` for browsers without it |
| `Referrer-Policy` | `no-referrer` | the path of a page never leaves the port in a link |
| `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy` | `same-origin` | a page of another origin gets no handle on a window and cannot embed an answer |
| `Cache-Control` | `no-store` on a page and every answer of the login and the logout; `no-cache` with an entity tag on a static file | a page shows data of the person who is logged in; a static file is checked at every use and loaded once |
| `Strict-Transport-Security` | not set | it binds every port of the host name, a port in plain HTTP mode included; an operator who wants it sets it at the reverse proxy |

Code that differs per operating system (service control, signals, disk space, file permissions, the user behind a call
on the local socket) lives in files with an operating system suffix, such as `_windows.go`. Each has a twin for the
other systems with the same function names, so no caller has a condition for the system. A gate cross-compiles every
supported target on each pull request.

The command that installs a new version of mirror
([decision 0031](../decisions/0031-updates-are-installed-by-a-person.md)) is not designed on this page. Issue #105
defines it.

## Layer rules

`internal/layers_test.go` reads this table and checks every import of the packages that build the binary. A package
may import only the packages in its row. Every row names only rows above it, so the table has no cycle. A row marked
"(planned)" names a package that does not exist yet
([decision 0085](../decisions/0085-leaf-packages-above-the-core.md)).

| Package | May import | Attack or failure the row prevents |
|---|---|---|
| `fileperm` | nothing | two checks of file rights that disagree: the config check passes a key file that the start refuses, or the other way round |
| `installer` | nothing | the code that runs programs with root rights reaches the database, the network, or the policy. `cmd/mirror` hands it the default config file and the functions that write the keys. |
| `safetext` | nothing | two text checks that disagree: the config check passes a reason that the audit log refuses at the start |
| `config` | `fileperm`, `safetext` | |
| `store` | `fileperm` | |
| `blob` | `fileperm` | |
| `upstream` | nothing | |
| `archive` | nothing | an archive reader that runs on hostile input gets a path to the disk, the network, or the database. Only `service` imports it. |
| `version` | nothing | two rules for one version: the policy, the feed, and the adapter compare a version by one key. `cmd/mirror` passes it to an adapter. |
| `policy` | `version` | a decision that depends on anything but its input: a version gets the same decision on every path |
| `ecosystem` | nothing | |
| `ecosystem/<type>` | `ecosystem` | code that parses hostile input gets a path to the network, the disk, the database, or the policy |
| `ecosystem/distro` (planned) | `ecosystem` | the same |
| `ecosystem/distro/<format>` (planned) | `ecosystem`, `ecosystem/distro` | the same |
| `audit` | `store`, `safetext` | |
| `alerts` | `store`, `audit`, `safetext` | an alert that changes without its audit log entry; an acknowledgment that a token can give |
| `command` (planned) | `store`, `audit` | a change that is written without the applied index or without its audit log entry; an apply that leaves two nodes with different state |
| `cluster` (planned) | `store`, `command` | a message from another node that reaches an operation, the policy, an upstream, or a blob: a node hands over commands and nothing else |
| `feed` | `fileperm`, `store`, `upstream`, `version` | a feed update that is pointed at an internal address |
| `gosumdb` | `store`, `upstream`, `ecosystem` | a lookup that is pointed at an internal address |
| `release` | nothing | a check of a release that reads the network or a file decides on more than the signed bytes it was given |
| `auth/oidc` | nothing | code that parses provider documents and tokens gets a path to the network, the database, or the disk: `auth` hands it the client of `upstream` |
| `auth` | `store`, `upstream`, `safetext`, `auth/oidc` | a login that is pointed at an internal address; a user or token name that the audit log refuses after it was accepted |
| `repoapi` | `ecosystem` | an operation of a user or an admin, a token function, or a database call linked into the repository port |
| `metrics` (planned) | nothing | an operation of a user or an admin linked into the metrics port: a stolen metrics token reads numbers and nothing else |
| `certs` | `fileperm` | code that holds the CA key gets a path to the network or the database |
| `server` | `certs` | a certificate that is signed anywhere but in `certs`: only `server` and `cmd/mirror` import it |
| `web` | nothing | |
| `apihttp` | nothing | shared API code that reaches the core: the operations a port may call stay in the row of its API |
| `i18n` | nothing | translated text in an API error, a log line, or a reason code, where scripts and searches need one fixed text. Only `userweb`, `adminweb`, and `tui` import it. |
| `hostcall` | nothing | a command that opens the database next to the running server: two writers on one file, and a change that skips the core |
| `tui` (planned) | `i18n`, `hostcall` | the same, for the terminal UI |
| `service/entries` | `config`, `store`, `version`, `policy` | |
| `service` | `config`, `store`, `blob`, `upstream`, `archive`, `version`, `policy`, `ecosystem`, `audit`, `alerts`, `command`, `cluster`, `feed`, `auth`, `metrics`, `service/entries` | |
| `service/exemptions` | `config`, `store`, `audit`, `alerts`, `policy`, `service`, `service/entries` | the same, for a decision on an exemption |
| `service/pins` | `config`, `store`, `audit`, `service`, `service/entries` | a pin that keeps the blob of a mirror that stores nothing |
| `service/settings` | `config`, `store`, `audit`, `safetext`, `service` | a setting of the database in force without the checks of the config file |
| `service/mirrors` | `config`, `store`, `audit`, `service` | the same, for a change of a mirror |
| `service/login` (planned) | `config`, `store`, `audit`, `alerts`, `auth`, `service` | the login, the session cookies, and the lockout of a web UI change the core only through the exported frame of `service` |
| `service/accounts` (planned) | `store`, `auth`, `service` | the same, for the reads of users and tokens |
| `service/auditlog` (planned) | `config`, `store`, `audit`, `service` | the same, for the reads, checks, and exports of the audit log |
| `service/user` | `store`, `service`, `service/exemptions`, `service/mirrors`, `service/login`, `service/accounts`, `service/auditlog` | a user operation that skips the permission check or the audit log entry of the core |
| `service/admin` | `store`, `service`, `service/exemptions`, `service/mirrors`, `service/pins`, `service/settings`, `service/accounts`, `service/auditlog` | the same, for an admin operation |
| `userapi` | `service/user`, `apihttp` | an admin operation linked into the user port: a stolen admin password changes nothing there |
| `userweb` | `web`, `i18n`, `service/user` | the same |
| `adminapi` | `service/admin`, `apihttp` | a handler that changes something without the permission check and the audit log entry |
| `hostapi` | `hostcall`, `service/admin` | the same, for a call on the local socket |
| `adminweb` | `web`, `i18n`, `service/user`, `service/admin` | the same |
| `cmd/mirror/internal/cliflag` (planned) | `config`, `auth`, `safetext` | two rules for one argument: the command line and the handler of the local socket check a token or session argument by one function |
| `cmd/mirror/internal/cli` (planned) | `cmd/mirror/internal/cliflag`, `config`, `hostcall`, `auth`, `safetext` | a command on the host that opens the database, the blobs, or the core next to the running server: it reaches the server through the local socket only |

- A key is a path under `internal/`, or a path from the root of the repository when it starts with `cmd/`. `<type>`
  and `<format>` match every directory at that depth; a literal row wins. A row covers its own directory only:
  `service` does not cover `service/user`.
- A directory with Go files under `internal/` or `cmd/mirror/internal/` without a row fails the test. So does a row
  without a directory, and a row marked "(planned)" whose directory exists.
- `cmd/mirror` may import every package. It passes the core to `repoapi` and to `metrics`, the routers and the
  handler of the local socket to `server`, and the CA certificate, which is public, to the core. No package under
  `internal/` imports `cmd/`.
- Test files follow the same rows. A test that needs several packages lives next to `layers_test.go`. The test checks
  test files once the package split ([decision 0085](../decisions/0085-leaf-packages-above-the-core.md)) has moved
  the tests that build their fixtures from packages outside their row.
- Calls to the feed and to the OIDC provider go through `upstream`
  ([decision 0023](../decisions/0023-oidc-own-implementation.md)). The OIDC provider can be on a private address
  when the operator names its exact host in `oidc.private_host`
  ([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)).

## The adapter interface

A sketch of `internal/ecosystem`. Names and signatures are not final.

```go
// Sketch, not final code.
type Adapter interface {
	// Type is the first path segment on the repository port, for example "npm".
	Type() string
	// Rewrites is false when the upstream signs its metadata. The core then serves
	// Metadata.Raw unchanged and never calls Render.
	Rewrites() bool
	// Parse maps the path after /<type>/<name>/ to a request, with no I/O.
	// An unknown path is an error, and no upstream is asked.
	Parse(method, path, accept string) (Request, error)
	// Metadata fetches, through f only, the documents that answer req and parses them.
	Metadata(ctx context.Context, f Fetcher, req Request) (Metadata, error)
	// Render writes the metadata in the form req asks for, without the versions in
	// hidden, and with file URLs that point to base, the URL of this mirror.
	Render(w io.Writer, req Request, md Metadata, hidden map[string]bool, base string) error
	// Refuse returns status and body of a block or an error, as the client of this type
	// shows it. code is a reason code of docs/concepts/04-policy-model.md.
	Refuse(req Request, code, message string) (status int, body []byte)
}

type Request struct {
	Kind    Kind   // KindMetadata or KindFile
	Package string // empty when the metadata covers a whole repository
	Path    string // what the client asked for, after /<type>/<name>/
	Form    string // the variant of the metadata the client asked for
	// Set by the core after Parse: the mirror and its upstream URL. One adapter serves every mirror of its
	// type, so state it keeps between requests is keyed by both.
	Mirror, Upstream string
}
type Metadata struct {
	Raw      []byte    // the upstream document, byte for byte
	Versions []Version // every version the document lists
}
type Version struct {
	Package, Version string
	Published        time.Time // zero when the upstream gives none
	Files            []File
}
type File struct {
	Path   string // where a client asks for the file
	Source string // where the core fetches it: relative to the upstream URL, or absolute
	Hashes []Hash // algorithm and value, as the upstream metadata states them
}

// Fetcher is the only way an adapter reaches an upstream. The core implements it on
// internal/upstream and adds the metadata cache, the limits, the credentials, and,
// where the adapter asks for it, decompression through internal/archive.
type Fetcher interface {
	Get(ctx context.Context, source, accept string) (io.ReadCloser, error)
}
```

An adapter that needs more asks for an interface of its own, which the core's fetcher also implements. The adapters
of `ecosystem/distro` use `distro.DecodingFetcher`: `GetDecoded` fetches a compressed index and returns its content
through `archive`, with a limit on the unpacked size.

What the core does with the answers:

- It decides for every `Version` through `policy`. An adapter never sees a decision, only `hidden`.
- It fetches a file only when the metadata has a `File` with that `Path`. Any other path is never asked upstream.
  It moves the bytes from `upstream` to `blob` itself: no method of an adapter gets them.
- It checks the file against every entry of `Hashes` with the algorithm the entry names, and always computes the
  sha256 for the blob name and the hash record. A file without a hash in the metadata is blocked.
- `Source` is data from the upstream. `upstream` applies its address check to it as to any other URL.
- The message it gives to `Refuse` for a block carries a link to the page of that version on the user web UI when the
  public address of the user port is set (`user.public_url`, `docs/concepts/07-configuration.md`). Without that
  setting it has no link.

### Checked against two package types

| Call | npm ([metadata format](https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md)) | APT ([repository format](https://wiki.debian.org/DebianRepository/Format)) and RPM ([createrepo_c manual](https://github.com/rpm-software-management/createrepo_c/blob/master/doc/createrepo_c.8.in)) |
|---|---|---|
| `Parse` | `left-pad` is metadata of one package; `left-pad/-/left-pad-1.3.0.tgz` is a file | `dists/bookworm/InRelease` and `repodata/repomd.xml` are metadata with no package name; `pool/main/c/curl/curl_7.88.1-10_amd64.deb` is a file |
| `Metadata` | fetches the full form, because only it has `time`; reads `time`, `dist.integrity`, and `dist.tarball` of each version | fetches the document the client named; checks an index against the checksum in the root document (`InRelease`, `repomd.xml`), then reads the path and checksum of every package file |
| `Published` | `time["1.3.0"]` | zero: there is no time per package. These types have no cooldown by default. |
| `Render` | drops hidden versions, points `dist-tags.latest` to a version that is left, rewrites `dist.tarball` to the mirror, builds the abbreviated form when `Form` asks for it | never called: `Rewrites` is false and the bytes go out unchanged, so the signature stays valid. A block acts on the file request only. |
| `Hashes` | one tarball; algorithm and hash from `dist.integrity` | one package file, hash from the index (`SHA256` in an APT `Packages` entry) |

APT and RPM indexes are compressed: the core decompresses them through `archive` before the adapter parses them.
The RPM adapter reads gzip and uncompressed package lists and refuses the others with `format-unsupported`; mirror
passes `repomd.xml.asc` through, and the client checks it ([decision 0082](../decisions/0082-rpm-repositories.md)).

## Three servers in one binary

`cmd/mirror` builds three routers and `server` starts one `http.Server` for each, with its own listener, address, TLS
settings, and limits ([decision 0015](../decisions/0015-three-ports.md)). The metrics port, the cluster port, and
the local socket are in [the second table](#the-other-listeners-and-who-may-dial).

| | Repository port | User port | Admin port |
|---|---|---|---|
| Routes from | `repoapi` | `userapi`, `userweb` | `userapi`, `userweb`, `adminapi`, `adminweb` |
| Serves | the package endpoints `/<type>/<name>/...` of every configured mirror | the user web UI and the user API | everything the user port serves, the admin web UI, the admin API, detailed health, the status endpoint with the active alerts ([decision 0039](../decisions/0039-alerts-through-a-status-endpoint-and-metrics.md)) |
| Callers | package clients with a pull token. A mirror can allow pulls without a token (`mirrors.<name>.pull_without_token`, [decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)). | readers and developers; every user can use it | security admins and admins |
| Routes that change policy, mirrors, users, login settings, or the tokens of other users | none | none | all of them, and approving an exemption |
| Bare `/livez` and `/readyz`: no token, no content ([decision 0040](../decisions/0040-clients-reach-a-cluster-through-a-load-balancer.md)) | yes | yes | no: detailed health and the status endpoint, with a login or a token with the scope `status.read` |
| Default address (`<port>.addresses`) | loopback | loopback | loopback |
| Default port (`<port>.port`, [decision 0038](../decisions/0038-port-numbers-by-first-digit.md)) | 6477 | 5477 | 4477 |
| TLS (`<port>.tls`) | on by default on every address, with a certificate from the CA of mirror. The other modes, set for this port: a certificate and key of the operator, a reverse proxy that ends TLS, or plain HTTP ([decision 0019](../decisions/0019-tls-on-by-default.md)). | the same | the same |
| Browser protection | none: no cookies, no forms | state-changing cross-origin requests are rejected ([`http.CrossOriginProtection`](https://pkg.go.dev/net/http#CrossOriginProtection)) | the same |
| Can be turned off | no | web UI and API each (`user.web_ui`, `user.api`); with both off the port is not opened | the same (`admin.web_ui`, `admin.api`) |

- A web UI and its API share a port and are separated by path. `docs/concepts/08-api.md` defines the paths.
- Every call into the core carries the port it came in on. How a session is bound to its port is defined in
  `docs/concepts/05-roles-and-auth.md`.
- In the reverse proxy mode, `server` takes the client address from the header of a proxy it trusts
  (`<port>.trusted_proxies`). No other package reads that header. For a port in the plain HTTP mode, `server` logs a
  warning at every start and reload.
- `/livez` says that the process answers, and `/readyz` that this node may serve now. `server` owns both routes. The
  answer of `/readyz` comes from the core, through a function that `cmd/mirror` passes in.

### The other listeners, and who may dial

| Listener or dialer | Package | Default | For |
|---|---|---|---|
| Listeners of the repository port, the user port, and the admin port | `server` | on, on loopback | the table above |
| Listener of the metrics port, 20477 (`metrics.port`, [decision 0038](../decisions/0038-port-numbers-by-first-digit.md)) | `server` | off (`metrics.enabled`). When it is on: always TLS, and every request needs a token with the scope `metrics.read`. | the numbers for a monitoring system ([decision 0039](../decisions/0039-alerts-through-a-status-endpoint-and-metrics.md)). [Alerts and metrics](12-alerts-and-metrics.md) lists the metrics and the alerts. |
| Listener of the local socket | `server` | on: a Unix domain socket in a folder that only the service user and the members of one named group can open; on Windows a named pipe with the same rights ([decision 0047](../decisions/0047-local-socket-names-the-caller-from-the-kernel.md)). With wider rights mirror refuses to start. | the calls of the command line and the terminal UI ([decision 0034](../decisions/0034-local-socket-for-commands.md)), defined in [operation on the host](11-host-operation.md). |
| Dialer of the local socket | `hostcall` | | the command line and the terminal UI |
| Listener and dialer of the cluster port, 10477 | `cluster`, planned | closed. An operator opens it with a command or a key in the terminal UI, without a restart. The change is written to the audit log and raises an alert ([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)). | the connections between the nodes of a cluster ([cluster mode](10-cluster-mode.md)) |
| Dialer to upstreams, the feed, and the OIDC provider | `upstream` | | every connection to a host that is not a node of the cluster |

No other package opens a listener or a dialer (see the gate rules).

On the ports, routes that change settings exist only on the admin port. The local socket carries the same operations
for the operator of the host. Three things hold this:

1. The layer table: `repoapi` imports only `ecosystem`, `metrics` imports nothing, and `userapi` and `userweb`
   cannot import `service/admin`, `adminapi`, `hostapi`, or `adminweb`.
2. A test builds the routers the way `cmd/mirror` does and sends every route of `adminapi` and `adminweb`, by
   method and path, to the repository router, the user router, and the metrics router. No handler may answer: it
   expects 404, or 405 where the path exists for another method.
3. No server uses the default router of `net/http` (see the gate rules).

## One package request

`GET /npm/main/left-pad/-/left-pad-1.3.0.tgz`, where `main` is a mirror of type npm and the file is not cached.

```mermaid
sequenceDiagram
    participant C as npm client
    participant R as repoapi
    participant A as auth
    participant S as service
    participant E as npm adapter
    participant P as policy
    participant U as upstream
    participant X as registry
    participant B as blob
    participant L as audit
    C->>R: ask for the file
    R->>S: request and token
    S->>S: 0 hold a fresh confirmation
    S->>A: 1 check the token
    A-->>S: 2 who is calling and what it may read
    S->>E: 3 parse the path
    S->>P: 4 decide by name
    S->>E: 5 read the metadata
    E->>S: fetch through the core
    S->>U: fetch the metadata
    U->>X: 6 HTTPS to a checked address
    S->>P: 7 decide for left-pad 1.3.0
    S->>U: 8 fetch the file
    U->>X: HTTPS to a checked address
    S->>B: write a temporary file
    S->>B: 9 compare the hashes and rename
    S->>B: 10 open the blob and check its hash
    S->>L: 11 write the audit log entry
    S-->>C: send the file through repoapi
```

| Step | Control | Acts in | When it fails (codes of `docs/concepts/04-policy-model.md`) |
|---|---|---|---|
| 0 | This node holds a fresh confirmation ([decision 0037](../decisions/0037-a-node-serves-only-with-a-fresh-confirmation.md)). A single node confirms itself. The check is defined in `docs/concepts/04-policy-model.md`. | `service` | `no-quorum`; nothing is decided |
| 1 | Authentication. On a mirror that allows pulls without a token (`mirrors.<name>.pull_without_token`, [decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)), the request goes on and the audit log names the address. Only step 0 and the limits on request size and rate in `server` come before it. | `auth`, called by `service` | rejected; nothing is parsed or fetched |
| 2 | Permission of the token for this mirror | `auth`, called by `service` | rejected |
| 3 | Only paths the protocol knows | adapter | `not-found`; no upstream is asked |
| 4 | Policy before any upstream request: private namespaces | `policy` | block `private-namespace`; the name is never sent to an upstream |
| 5, 6 | Upstream fetch through the SSRF-safe client: every redirect checked again, size and time limits, HTTPS and public addresses only unless an admin named the exact host (`mirrors.<name>.upstream_private_host`, [decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)) | `upstream` | `upstream-unavailable` or `size-limit`: unknown metadata is not served |
| 7 | Policy for the version: all checks, in the order that `docs/concepts/04-policy-model.md` defines. A missing publish time blocks. | `policy` | block with the reason code of the check, in the form `Refuse` gives it |
| 8 | Upstream fetch of the file, same client. Only a file the metadata names. | `upstream`, then `blob` | `upstream-unavailable`, `size-limit`, or `storage-full` |
| 9 | Hash check against the upstream metadata and against the hash record. The first sight writes the hash record, as a command. A check that reads inside the file runs after it, on the temporary file, through `archive`. | `service` compares what `blob` computed | `download-mismatch`; a file that is not a valid archive: `download-invalid`; against the hash record: block `hash-mismatch` and an alert, with no override |
| 10 | Blob store: the hash is checked before the file is handed out ([decision 0011](../decisions/0011-local-cache-and-safety-rules.md)) | `blob` | `quarantined`, or the repair that `docs/concepts/09-storage-and-cache.md` defines |
| 11 | Audit log entry, written before the first byte is sent | `audit`, called by `service` | `audit-unavailable`; nothing is sent |

- No byte leaves before steps 10 and 11 passed. mirror does not pass a file through while it downloads it.
- A cached file skips steps 8 and 9. Steps 0 to 7, 10, and 11 run on every request.
- A metadata request runs steps 0 to 7 with a decision for every version, then `Render` hides the blocked ones.

## One change by a user and by an admin

A developer asks for an exemption for `left-pad 1.3.0` on the user port. A security admin approves it on the admin
port. Both operations run the same seven steps.

```mermaid
flowchart TD
    A1["user web UI form"] --> U["user operation, ask for an exemption"]
    A2["user API request"] --> U
    B1["admin web UI form"] --> D["admin operation, approve the exemption"]
    B2["admin API request"] --> D
    B3["command or terminal UI on the local socket"] --> D
    U --> S["service runs the operation"]
    D --> S
    S --> P1["1 who is calling"]
    P1 --> P2["2 auth says the role may do this"]
    P2 --> P3["3 the input is valid"]
    P3 --> P4["4 the config file does not fix this setting"]
    P4 --> K["5 the core builds a command with the time and the new ids and the actor"]
    K --> T["6 the apply function writes the change and the applied index and the audit log entry in one transaction"]
    T --> R["7 the caller gets the result as HTML or JSON or text"]
```

- A step that fails stops the operation: nothing is written, and the caller gets the reason.
- A web UI, its API, and a command on the host call the same operation
  ([decision 0007](../decisions/0007-config-file-equal-to-web-ui.md)).
- In step 1, `auth` says who is calling on a port. On the local socket the caller is the operator of the host:
  `server` reads the operating system user where the system reports it, and the audit log entry names that user
  ([decision 0034](../decisions/0034-local-socket-for-commands.md)). What this caller may do is defined in
  `docs/concepts/05-roles-and-auth.md`.
- On a web UI the caller is the person of the session: the page passes the person to the operation, which checks the
  role at this request, and the audit log entry names the user as `user:<id>`. Through the API the caller is the
  token, `token:<id>`. The changes that no token may make, such as a new token, a change of a user, or the
  acknowledgment of an alert, take the person of a session only.
- Step 6 is one transaction, so no change exists without its audit log entry: the audit log is a table in the
  database ([decision 0027](../decisions/0027-audit-log-in-the-database.md)).
- On a single node the change is live for the next request, without a restart. When a change is in force on every
  node of a cluster is defined in [cluster mode](10-cluster-mode.md#when-a-change-is-in-force-on-every-node).

## Agreed state and node state

A single node is a cluster of one
([decision 0033](../decisions/0033-cluster-with-a-quorum-and-own-consensus-code.md)), so these rules hold on every
installation. [Cluster mode](10-cluster-mode.md) builds on them.

| State | What | Written by |
|---|---|---|
| Agreed state | policy, mirrors, users, roles, tokens, exemptions, hash records, quarantine marks, alert acknowledgments | the apply function in `command`, and nothing else |
| Node state | cache and blobs, the last use of a token, the idle time of a session, failed-login counters, metrics, scrub progress | the package that owns it, without a command |

- Agreed state and node state are in separate tables.
- Every change to agreed state is a command with a kind and a version. It carries every input that could differ
  between nodes: the time, new ids, the actor.
- One apply function writes a command in one transaction, together with the applied index. On a single node the log
  of commands has one member.
- Applying is deterministic: it uses no clock, no random number, no order of a map, and no setting of the node. Two
  nodes that apply the same commands then hold the same agreed state. A command of an unknown kind stops the apply.
- No change of agreed state depends on a timer of one node. An expiry is evaluated when it is read.
- Every audit log entry carries a node id, a sequence number of that node, and the hash of the entry before it.
- A node id is random and never reused. A database that is restored from a backup gets a new node id when it rejoins
  a cluster.

## A changed config file

1. The reload command reaches the running mirror through the local socket
   ([decision 0034](../decisions/0034-local-socket-for-commands.md)); `docs/concepts/07-configuration.md` names the
   command.
2. `config` reads and checks the whole file.
3. `service` applies the new settings in one step and writes the audit log entry with the keys that changed. A value
   that the file sets for agreed state becomes a command, as a change from the admin API does. `server` applies the
   listener settings that can change in a running process.

A file that fails the check in step 2 changes nothing: the running settings stay in force, and the error names the
line and the reason. Which settings need a restart is listed in `docs/concepts/07-configuration.md`.

Each listener reads its TLS settings through one pointer that a reload swaps
([`tls.Config.GetConfigForClient`](https://pkg.go.dev/crypto/tls#Config)), so a new certificate needs no restart.
Open connections keep the old one.

## Rules a gate can check

All rules in this section are proposed. They apply to `cmd/` and `internal/`, not to `tools/`.

| Proposed rule | Rule in [AGENTS.md](../../AGENTS.md) | Attack or failure it prevents | Holds as written |
|---|---|---|---|
| No `import "C"`, no `unsafe` | 7; `unsafe` backs 4 | a build that needs a C compiler; a parser bug that becomes memory corruption | yes, for the code of this repository |
| Production code uses `os/exec` only in `internal/installer` ([decision 0009](../decisions/0009-installer-subcommand.md), [decision 0078](../decisions/0078-service-setup-per-system.md)), with an absolute program path, a fixed argument list, and a fixed environment. A test may run a real client with `os/exec` when the test sets every setting of that client | 4, 7 | a crafted name or file that ends up in a command line | yes |
| HTTP clients and dialers only in `internal/upstream`; the dialer of the cluster port only in `internal/cluster`, and the dialer of the local socket only in `internal/hostcall` | 4 | a second client that skips the address check and reaches `127.0.0.1` or `169.254.169.254` | no, see 1 |
| `database/sql` only in `internal/store` | none directly: [decision 0032](../decisions/0032-built-in-database-only.md); backs 6 | a second SQL path that reads a secret field without its encryption | yes |
| `archive/*` and `compress/*` readers only in `internal/archive`, and `zip.NewReader` in `internal/feed` | 4; [decision 0021](../decisions/0021-archives-read-in-memory.md), [decision 0046](../decisions/0046-malware-feed-archive-on-disk.md) | an archive entry written to disk under a name from the archive; a small file that expands until disk or memory is full | yes, in this form; see 2 |
| A dependency is imported only where its record allows it: the database driver in `internal/store` ([decision 0032](../decisions/0032-built-in-database-only.md)), `golang.org/x/term` in `internal/tui` ([decision 0035](../decisions/0035-terminal-ui-with-own-code.md)), `golang.org/x/crypto/argon2` in `internal/auth` ([decision 0024](../decisions/0024-argon2id-password-hash.md)), `golang.org/x/sys/windows` in files with the suffix `_windows.go` ([decision 0025](../decisions/0025-windows-acl-with-x-sys.md)), `golang.org/x/sys/unix` in files with the suffix `_darwin.go` ([decision 0047](../decisions/0047-local-socket-names-the-caller-from-the-kernel.md)) | none directly: [decision 0001](../decisions/0001-go-static-binary-few-dependencies.md) | a module that spreads through the code: every importer is one more place that an update of the module can break, and one more to read when the module is reviewed | yes |
| No `InsecureSkipVerify` | 1, 4 | someone on the network path replaces the metadata and the hashes in it, and the hash check passes | yes, in tests too: a test server brings a client that trusts it |
| No `text/template` for HTML | 4 | a package description from an upstream runs as script in the browser of an admin | no, see 3 |
| No default router: no `http.DefaultServeMux`, `http.Handle`, `http.HandleFunc`, no import of `net/http/pprof` or `expvar` (added here) | 5 | an import [registers debug routes](https://pkg.go.dev/net/http/pprof) on the default router, and they appear on every port | yes |
| No `os`, `net`, `net/http`, `path/filepath` in `internal/ecosystem/` and `internal/policy` (added here) | 4 | the same as the layer rows for adapters and `policy`, for the standard library | yes |
| Listeners only in `internal/server` and, for the cluster port, in `internal/cluster`; `x509.CreateCertificate` only in `internal/certs` (added here) | 5; [decision 0019](../decisions/0019-tls-on-by-default.md) | a listener opened elsewhere speaks plain HTTP without the operator's choice and skips the loopback default; a second place that signs certificates needs the CA key | yes |
| In `internal/command`: no clock, no random number, no `os`, no `range` over a map. A function of `store` that writes an agreed table is called only from there (added here) | none directly: [decision 0033](../decisions/0033-cluster-with-a-quorum-and-own-consensus-code.md) | two nodes apply the same command and hold different state; a change that skips the applied index exists on one node only | no, see 4 |

The narrow forms:

1. HTTP clients. The servers import `net/http` and `net`, so the gate matches names: `http.Client`, `http.Transport`,
   `http.DefaultClient`, `http.Get`, `http.Post*`, `httputil.ReverseProxy`, `net.Dial*`, `net.Resolver`, `tls.Dial*`,
   and the like. Test files are exempt: a test talks to its own test server. The OIDC login is code of mirror on
   the standard library and uses the client of `upstream`
   ([decision 0023](../decisions/0023-oidc-own-implementation.md)). In `internal/hostcall` the gate allows one dial,
   with the network `unix`, and on Windows the opening of the named pipe
   ([decision 0047](../decisions/0047-local-socket-names-the-caller-from-the-kernel.md)).
2. Archives and decompression. Decided: [decision 0021](../decisions/0021-archives-read-in-memory.md). The gate
   matches reader constructors such as `gzip.NewReader`, `zip.NewReader`, and `tar.NewReader`; compressing a
   response for a client is not reading upstream data and stays allowed.
   - What `archive` reads is used for checks only. A client always gets the stored file, byte for byte. mirror and a
     client can read the same archive differently, so a check on the content is a check of what mirror read.
   - A file over a limit is blocked, with a reason code. `archive` has fuzz tests and tests with hostile archives.
   - Which package types read inside an archive, and for which check, is decided per adapter. The first known use is
     the hash of a Go module, which the checksum database computes over the files inside the zip
     ([`dirhash.Hash1`](https://pkg.go.dev/golang.org/x/mod/sumdb/dirhash#Hash1)).
   - APT clients must support xz for indexes, and RPM metadata can be bz2, gz, zck, zstd, or xz (sources in the
     adapter check). The [standard library](https://pkg.go.dev/compress) of Go 1.27 has no xz and no zstd reader;
     see [Open decisions](#open-decisions).
   - `net/http` decodes a gzip response by itself when it asked for gzip
     ([`Transport.DisableCompression`](https://pkg.go.dev/net/http#Transport)), and no import shows it. `upstream`
     turns this off, so that every decompression runs in `archive` under its limits.
   - The malware feed is the one exception ([decision 0046](../decisions/0046-malware-feed-archive-on-disk.md)): it
     reads the `all.zip` archive of the [OSV export](https://google.github.io/osv.dev/data/) with `archive/zip` on a
     private temp file, after a check that bounds the central directory, and writes no entry to disk.
3. Templates. A gate cannot see what is HTML. Narrow form: no `text/template` in `cmd/` and `internal/`, and no
   conversion of a value that is not a constant to `template.HTML`, `template.JS`, `template.CSS`, or `template.URL`.
4. Apply. The gate matches `time.Now`, `time.Since`, and `time.Until`, and the imports `math/rand`, `math/rand/v2`,
   `crypto/rand`, and `os`. A `range` over a map needs the type of the value, so this part of the gate reads types.
   `store` keeps the functions that write an agreed table on one type, and the gate matches calls on that type. A
   setting of the node cannot reach the apply function: `command` does not import `config`.

## Where state lives

| State | Where | What | Read and written by |
|---|---|---|---|
| Database | one encrypted SQLite file outside the storage folder, at `database.path` ([decision 0032](../decisions/0032-built-in-database-only.md)) | agreed state and node state, in separate tables (see [Agreed state and node state](#agreed-state-and-node-state)). Settings that are not in the config file: mirrors, policies, lists, exemptions; users, roles, tokens; upstream credentials; hash records; quarantine marks; the applied index; parsed metadata; the list of blobs with size, last use, and pin; feed entries; the node id; the audit log ([decision 0027](../decisions/0027-audit-log-in-the-database.md)) | `store` only |
| Blob files | the storage folder, `storage.dir` | package files, files that are being downloaded, quarantined files. Files from an upstream that needs credentials are stored encrypted, by `blob`, with a second key file next to the key file of the database ([decision 0026](../decisions/0026-encrypt-blobs-from-private-upstreams.md)). | `blob` only |
| Config file | a path the operator chooses | settings, and references to secrets, never the secrets | read by `config` at start and at a reload; written only by `mirror config init` |
| CA key | its own file in `tls.ca_dir`, outside the storage folder, protected like the key file of the database | the private key of the intermediate certificate, which signs the server certificates. A client that trusts the CA trusts every certificate this key signs for a name within the name constraints ([decision 0073](../decisions/0073-ca-limited-to-the-names-it-serves.md)). The key of the CA certificate is never stored. | `certs` only; created at the first start. In a cluster only the voting nodes hold it ([decision 0055](../decisions/0055-node-keys-joins-and-the-ca-key.md)). |
| CA certificate | next to the CA key | public: the one file the operator gives to clients. mirror shows its fingerprint at the start. | written by `certs`; `service` gets a copy for the client setup page |
| Intermediate certificate | next to the CA key | public: signed by the CA certificate; every server certificate is sent with it | written by `certs` |
| CA lock | `ca.lock` next to the CA key | empty; a running mirror holds a lock on it from start to stop, so no second mirror and no `mirror certs new-ca` changes the CA it signs with | `certs` |
| Server certificate | memory | issued by `certs` at every start and renewed by it; clients keep the same CA certificate | `certs`, used by `server` |
| Database backups | next to the database; `docs/concepts/09-storage-and-cache.md` says where | copies of the database from before a migration, encrypted with the same key ([decision 0030](../decisions/0030-migrations-at-start-after-a-backup.md)) | `store` only |
| Key file | its own file outside the storage folder, at `database.key_file`, mode 0600 | the key of the database | read by `store` at start. `mirror serve` creates it at the first start, when neither the database nor the key file exists; the installer may create it earlier ([decision 0009](../decisions/0009-installer-subcommand.md)). A database without its key file: mirror refuses to start. |

`docs/concepts/09-storage-and-cache.md` defines tables, cache limits, cleanup, and the place of raw metadata
documents. `docs/concepts/07-configuration.md` defines the settings and the default paths.

The database runs in a rollback journal mode, because the encrypting file layer of the driver has no write-ahead log
([its documentation](https://pkg.go.dev/modernc.org/sqlite/vfs/xts)). `store` commits the writes of requests that run
at the same time together, so the audit log entries of many pulls share one commit. No code opens the database file
next to the driver, and no second process opens it while mirror runs: a command reaches the running mirror through
the local socket ([decision 0034](../decisions/0034-local-socket-for-commands.md)). Each node of a cluster has its
own database file and its own key ([decision 0032](../decisions/0032-built-in-database-only.md)).

A secret has one type in the code. Its text form and its JSON form are always the redacted form, so no call site
can print a secret by mistake.

## Open decisions

The package request runs in `service`, and the audit log is a table in the database
([decision 0027](../decisions/0027-audit-log-in-the-database.md)). One point stays open:

| Decision | Options | Decided by |
|---|---|---|
| Decoders for xz and zstd, for APT and RPM indexes | (a) a dependency for each; (b) own decoders; (c) only upstreams that also offer gzip | the concepts of the RPM and APT adapters. (c) needs no new code, but the Debian format tells servers to offer only xz. Until then the RPM adapter is (c) ([decision 0082](../decisions/0082-rpm-repositories.md)). |
