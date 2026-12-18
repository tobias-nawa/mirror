# Architecture

Which package owns what, which package may import which, and where each control acts on a request. This page describes
the planned design; today the binary only prints its version.

The terms are defined in `docs/concepts/01-overview.md`. On this page, the core is `internal/service`.

## Packages

All server code is under `internal/`. `cmd/mirror` holds `main` and the command line: `mirror serve` loads the
config, builds every package, gives each one its settings, and starts the three servers.

| Package | Owns | Must not |
|---|---|---|
| `config` | reading and checking the config file, the built-in defaults | read the database, open a connection, print the value of a secret |
| `store` | the database: schema, every query, encryption of secret fields; the migration files inside the binary, the table of applied migrations, and the backup before a migration ([decision 0030](../decisions/0030-migrations-at-start-after-a-backup.md)) | offer a way to change or delete an audit entry |
| `blob` | the storage folder (`storage.dir`): files named by the sha256 of their content, temporary file, hash, rename, check before every read, eviction, quarantine | take a file name or a path from a caller |
| `upstream` | every outbound connection, to upstreams, the feed, and the OIDC provider: the SSRF-safe HTTP client, HTTPS and public addresses only unless an admin named the exact host (`mirrors.<name>.upstream_private_host`, `oidc.private_host`; [decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)), address check on each connection and redirect, size and time limits, attaching upstream credentials | parse package metadata, or send a credential to a host other than the one it belongs to |
| `archive` | reading inside an upstream archive and decompressing upstream data: in memory, as a stream, with fixed limits on the number of entries, the size of one entry, the total size after decompression, and the time ([decision 0021](../decisions/0021-archives-read-in-memory.md)) | write a file, build a path or a command from an entry name, hand what it read to a client |
| `policy` | the decision for one version: serve or block, with the reason | do I/O, read the clock, import a package of mirror |
| `ecosystem` | the adapter interface and the types of a package request | know a single package type |
| `ecosystem/<type>` | one adapter each: `gomod`, `pypi`, `npm`, `oci`, `cargo`, `maven`, `nuget` | open a connection, write a file, decide policy |
| `ecosystem/distro` | what the Linux distribution formats share: signed metadata passed through, the list of files and checksums | the same as an adapter |
| `ecosystem/distro/<format>` | one adapter each: `rpm`, `apt`, `apk`, `pacman` | the same as an adapter |
| `audit` | the audit log: the event types and the one function that appends | change or remove an event, record a secret |
| `feed` | fetching the malware feed, and the answer to "is this version reported" | decide: it reports, `policy` decides |
| `auth` | users, password hashes, roles, tokens, sessions, OIDC login: who is calling and what may they do | register a route, keep a password or a token readable |
| `service` | the core: the package request; the steps every operation runs (who is calling, permission, input check, one transaction with the audit log entry); the background jobs (feed update, cache cleanup, check of stored files); applying a reloaded config. It alone calls `auth` and writes the audit log. | render HTML or JSON, name a concrete adapter |
| `service/user` | the user operations: see mirrors, packages, versions, and decisions with their reasons; the client setup; one's own tokens, password, and sessions; ask for an exemption | change policy, mirrors, users, login settings, or the tokens of another user |
| `service/admin` | the admin operations: every change of policy, mirrors, users, login settings, or the tokens of other users; approving an exemption; metrics and detailed health | run a change outside the steps of the core |
| `certs` | the CA of mirror: the CA key, the CA certificate, and the server certificate it issues and renews, with the names the operator sets in `tls.names` ([decision 0019](../decisions/0019-tls-on-by-default.md)) | open a connection, hand the CA key to a caller |
| `server` | one HTTP server per port: listener, address, the TLS mode of the port (`<port>.tls`), the client address from a trusted reverse proxy (`<port>.trusted_proxies`), limits and timeouts, the bare health route | know a route other than the bare health route, read the CA key |
| `repoapi` | the routes of the repository port, and the interface with the one function through which it reaches the core | change a setting, import any package but `ecosystem` |
| `web` | what both web UIs share: layout templates, embedded static files, rendering | register a route, call an operation |
| `i18n` | the translated text of the two web UIs: one XLIFF file per language inside the binary, read at start; English is the source and the fallback ([decision 0028](../decisions/0028-web-ui-languages.md)) | translate the command line, logs, API errors, or reason codes |
| `userapi` | the routes of the user API | hold logic: one route calls one operation of `service/user` |
| `userweb` | the pages of the user web UI | hold logic, or build HTML outside `html/template` |
| `adminapi` | the routes of the admin API under `/api/v1`, metrics, detailed health | hold logic: one route calls one operation of `service/admin` |
| `adminweb` | the pages of the admin web UI | the same as `userweb` |

Code that differs per operating system (service control, signals, disk space, file permissions) lives in files with an
operating system suffix, such as `_windows.go`. Each has a twin for the other systems with the same function names,
so no caller has a condition for the system. A gate cross-compiles every supported target on each pull request.

The command that installs a new version of mirror
([decision 0031](../decisions/0031-updates-are-installed-by-a-person.md)) is not designed on this page. Issue #105
defines it.

## Layer rules

The table is the content of the planned test `internal/layers_test.go`. A package may import only the packages in its
row. Every row names only rows above it, so the table has no cycle.

| Package | May import | Attack or failure the row prevents |
|---|---|---|
| `config` | nothing | |
| `store` | nothing | |
| `blob` | nothing | |
| `upstream` | nothing | |
| `archive` | nothing | an archive reader that runs on hostile input gets a path to the disk, the network, or the database. Only `service` imports it. |
| `policy` | nothing | a decision that depends on anything but its input: a version gets the same decision on every path |
| `ecosystem` | nothing | |
| `ecosystem/<type>` | `ecosystem` | code that parses hostile input gets a path to the network, the disk, the database, or the policy |
| `ecosystem/distro` | `ecosystem` | the same |
| `ecosystem/distro/<format>` | `ecosystem`, `ecosystem/distro` | the same |
| `audit` | `store` | |
| `feed` | `store`, `upstream` | a feed update that is pointed at an internal address |
| `auth` | `store`, `upstream` | a login that is pointed at an internal address |
| `repoapi` | `ecosystem` | an operation of a user or an admin, a token function, or a database call linked into the repository port |
| `certs` | nothing | code that holds the CA key gets a path to the network or the database |
| `server` | `certs` | a certificate that is signed anywhere but in `certs`: only `server` and `cmd/mirror` import it |
| `web` | nothing | |
| `i18n` | nothing | translated text in an API error, a log line, or a reason code, where scripts and searches need one fixed text. Only `userweb` and `adminweb` import it. |
| `service` | `config`, `store`, `blob`, `upstream`, `archive`, `policy`, `ecosystem`, `audit`, `feed`, `auth` | |
| `service/user` | `store`, `service` | a user operation that skips the permission check or the audit log entry of the core |
| `service/admin` | `store`, `service` | the same, for an admin operation |
| `userapi` | `service/user` | an admin operation linked into the user port: a stolen admin password changes nothing there |
| `userweb` | `web`, `i18n`, `service/user` | the same |
| `adminapi` | `service/admin` | a handler that changes something without the permission check and the audit log entry |
| `adminweb` | `web`, `i18n`, `service/user`, `service/admin` | the same |

- A key is a path under `internal/`. `<type>` and `<format>` match every directory at that depth; a literal row wins.
  A row covers its own directory only: `service` does not cover `service/user`.
- A directory under `internal/` without a row fails the test. So does a row without a directory.
- `cmd/mirror` may import every package. It passes the core to `repoapi`, the routers to `server`, and the CA
  certificate, which is public, to the core. No package under `internal/` imports `cmd/`.
- Test files follow the same rows. A test that needs several packages lives next to `layers_test.go`.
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
Whether `repodata/repomd.xml` is signed is not verified here.

## Three servers in one binary

`cmd/mirror` builds three routers and `server` starts one `http.Server` for each, with its own listener, address, TLS
settings, and limits ([decision 0015](../decisions/0015-three-ports.md)).

| | Repository port | User port | Admin port |
|---|---|---|---|
| Routes from | `repoapi` | `userapi`, `userweb` | `userapi`, `userweb`, `adminapi`, `adminweb` |
| Serves | the package endpoints `/<type>/<name>/...` of every configured mirror | the user web UI and the user API | everything the user port serves, the admin web UI, the admin API, metrics, detailed health |
| Callers | package clients with a pull token. A mirror can allow pulls without a token (`mirrors.<name>.pull_without_token`, [decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)). | readers and developers; every user can use it | security admins and admins |
| Routes that change policy, mirrors, users, login settings, or the tokens of other users | none | none | all of them, and approving an exemption |
| Bare `/healthz`: no token, no information | yes | yes | detailed health instead, with a login |
| Default address (`<port>.addresses`) | loopback | loopback | loopback |
| Default port (`<port>.port`, [decision 0022](../decisions/0022-port-numbers.md)) | 6477 | 6478 | 7377 |
| TLS (`<port>.tls`) | on by default on every address, with a certificate from the CA of mirror. The other modes, set for this port: a certificate and key of the operator, a reverse proxy that ends TLS, or plain HTTP ([decision 0019](../decisions/0019-tls-on-by-default.md)). | the same | the same |
| Browser protection | none: no cookies, no forms | state-changing cross-origin requests are rejected ([`http.CrossOriginProtection`](https://pkg.go.dev/net/http#CrossOriginProtection)) | the same |
| Can be turned off | no | web UI and API each (`user.web_ui`, `user.api`); with both off the port is not opened | the same (`admin.web_ui`, `admin.api`) |

- A web UI and its API share a port and are separated by path. `docs/concepts/08-api.md` defines the paths.
- Every call into the core carries the port it came in on. How a session is bound to its port is defined in
  `docs/concepts/05-roles-and-auth.md`.
- In the reverse proxy mode, `server` takes the client address from the header of a proxy it trusts
  (`<port>.trusted_proxies`). No other package reads that header. For a port in the plain HTTP mode, `server` logs a
  warning at every start and reload.

Routes that change settings exist only on the admin port. Three things hold this:

1. The layer table: `repoapi` imports only `ecosystem`, and `userapi` and `userweb` cannot import `service/admin`,
   `adminapi`, or `adminweb`.
2. A test builds the three routers the way `cmd/mirror` does and sends every route of `adminapi` and `adminweb`, by
   method and path, to the repository router and to the user router. No handler may answer: it expects 404, or 405
   where the path exists for another method.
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
| 1 | Authentication. On a mirror that allows pulls without a token (`mirrors.<name>.pull_without_token`, [decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)), the request goes on and the audit log names the address. Only the limits on request size and rate in `server` come before it. | `auth`, called by `service` | rejected; nothing is parsed or fetched |
| 2 | Permission of the token for this mirror | `auth`, called by `service` | rejected |
| 3 | Only paths the protocol knows | adapter | `not-found`; no upstream is asked |
| 4 | Policy before any upstream request: private namespaces | `policy` | block `private-namespace`; the name is never sent to an upstream |
| 5, 6 | Upstream fetch through the SSRF-safe client: every redirect checked again, size and time limits, HTTPS and public addresses only unless an admin named the exact host (`mirrors.<name>.upstream_private_host`, [decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)) | `upstream` | `upstream-unavailable` or `size-limit`: unknown metadata is not served |
| 7 | Policy for the version: all checks, in the order that `docs/concepts/04-policy-model.md` defines. A missing publish time blocks. | `policy` | block with the reason code of the check, in the form `Refuse` gives it |
| 8 | Upstream fetch of the file, same client. Only a file the metadata names. | `upstream`, then `blob` | `upstream-unavailable`, `size-limit`, or `storage-full` |
| 9 | Hash check against the upstream metadata and against the hash record. The first sight writes the hash record. A check that reads inside the file runs after it, on the temporary file, through `archive`. | `service` compares what `blob` computed | `download-mismatch`; against the hash record: block `hash-mismatch` and an alert, with no override |
| 10 | Blob store: the hash is checked before the file is handed out ([decision 0011](../decisions/0011-local-cache-and-safety-rules.md)) | `blob` | `quarantined`, or the repair that `docs/concepts/09-storage-and-cache.md` defines |
| 11 | Audit log entry, written before the first byte is sent | `audit`, called by `service` | `audit-unavailable`; nothing is sent |

- No byte leaves before steps 10 and 11 passed. mirror does not pass a file through while it downloads it.
- A cached file skips steps 8 and 9. Steps 1 to 7, 10, and 11 run on every request.
- A metadata request runs steps 1 to 7 with a decision for every version, then `Render` hides the blocked ones.

## One change by a user and by an admin

A developer asks for an exemption for `left-pad 1.3.0` on the user port. A security admin approves it on the admin
port. Both operations run the same six steps in the core.

```mermaid
flowchart TD
    A1["user web UI form"] --> U["user operation, ask for an exemption"]
    A2["user API request"] --> U
    B1["admin web UI form"] --> D["admin operation, approve the exemption"]
    B2["admin API request"] --> D
    B3["command line"] --> D
    U --> S["service runs the operation"]
    D --> S
    S --> P1["1 auth says who is calling"]
    P1 --> P2["2 auth says the role may do this"]
    P2 --> P3["3 the input is valid"]
    P3 --> P4["4 the config file does not fix this setting"]
    P4 --> T["5 one database transaction writes the change and the audit log entry"]
    T --> R["6 the caller gets the result as HTML or JSON or text"]
```

- A step that fails stops the operation: nothing is written, and the caller gets the reason.
- A web UI, its API, and the command line call the same operation
  ([decision 0007](../decisions/0007-config-file-equal-to-web-ui.md)). How a command on the host is authorized is
  open decision 3 of `docs/concepts/05-roles-and-auth.md`.
- Step 5 is one transaction, so no change exists without its audit log entry: the audit log is a table in the
  database ([decision 0027](../decisions/0027-audit-log-in-the-database.md)).
- The change is live for the next request, without a restart.

## A changed config file

1. `cmd/mirror` receives the reload request; `docs/concepts/07-configuration.md` names the command.
2. `config` reads and checks the whole file.
3. `service` applies the new settings in one step and writes the audit log entry with the keys that changed.
   `server` applies the listener settings that can change in a running process.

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
| `os/exec` only in the installer package (planned, [decision 0009](../decisions/0009-installer-subcommand.md)) | 4, 7 | a crafted name or file that ends up in a command line | yes; the installer package gets its rows on this page when it is designed |
| HTTP clients and dialers only in `internal/upstream` | 4 | a second client that skips the address check and reaches `127.0.0.1` or `169.254.169.254` | no, see 1 |
| `database/sql` only in `internal/store` | none directly: [decision 0003](../decisions/0003-sqlite-encrypted-store.md); backs 6 | a second SQL path that reads a secret field without its encryption | yes |
| `archive/*` and `compress/*` readers only in `internal/archive` | 4; [decision 0021](../decisions/0021-archives-read-in-memory.md) | an archive entry written to disk under a name from the archive; a small file that expands until disk or memory is full | yes, in this form; see 2 |
| A dependency is imported only where its record allows it: the database driver in `internal/store` ([decision 0003](../decisions/0003-sqlite-encrypted-store.md)), `golang.org/x/crypto/argon2` in `internal/auth` ([decision 0024](../decisions/0024-argon2id-password-hash.md)), `golang.org/x/sys/windows` in files with the suffix `_windows.go` ([decision 0025](../decisions/0025-windows-acl-with-x-sys.md)) | none directly: [decision 0001](../decisions/0001-go-static-binary-few-dependencies.md) | a module that spreads through the code: every importer is one more place that an update of the module can break, and one more to read when the module is reviewed | yes |
| No `InsecureSkipVerify` | 1, 4 | someone on the network path replaces the metadata and the hashes in it, and the hash check passes | yes, in tests too: a test server brings a client that trusts it |
| No `text/template` for HTML | 4 | a package description from an upstream runs as script in the browser of an admin | no, see 3 |
| No default router: no `http.DefaultServeMux`, `http.Handle`, `http.HandleFunc`, no import of `net/http/pprof` or `expvar` (added here) | 5 | an import [registers debug routes](https://pkg.go.dev/net/http/pprof) on the default router, and they appear on every port | yes |
| No `os`, `net`, `net/http`, `path/filepath` in `internal/ecosystem/` and `internal/policy` (added here) | 4 | the same as the layer rows for adapters and `policy`, for the standard library | yes |
| Listeners only in `internal/server`, and `x509.CreateCertificate` only in `internal/certs` (added here) | 5; [decision 0019](../decisions/0019-tls-on-by-default.md) | a listener opened elsewhere speaks plain HTTP without the operator's choice and skips the loopback default; a second place that signs certificates needs the CA key | yes |

The narrow forms:

1. HTTP clients. The servers import `net/http` and `net`, so the gate matches names: `http.Client`, `http.Transport`,
   `http.DefaultClient`, `http.Get`, `http.Post*`, `httputil.ReverseProxy`, `net.Dial*`, `net.Resolver`, `tls.Dial*`,
   and the like. Test files are exempt: a test talks to its own test server. The OIDC login is code of mirror on
   the standard library and uses the client of `upstream`
   ([decision 0023](../decisions/0023-oidc-own-implementation.md)).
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
   - The malware feed needs no archive: the [OSV export](https://google.github.io/osv.dev/data/) has single records.
3. Templates. A gate cannot see what is HTML. Narrow form: no `text/template` in `cmd/` and `internal/`, and no
   conversion of a value that is not a constant to `template.HTML`, `template.JS`, `template.CSS`, or `template.URL`.

## Where state lives

| State | Where | What | Read and written by |
|---|---|---|---|
| Database | one encrypted SQLite file outside the storage folder, at `database.path` ([decision 0003](../decisions/0003-sqlite-encrypted-store.md)) | settings that are not in the config file: mirrors, policies, lists, exemptions; users, roles, tokens; upstream credentials; hash records; parsed metadata; the list of blobs with size, last use, pin, and quarantine; feed entries; the audit log ([decision 0027](../decisions/0027-audit-log-in-the-database.md)) | `store` only |
| Blob files | the storage folder, `storage.dir` | package files, files that are being downloaded, quarantined files. Files from an upstream that needs credentials are stored encrypted, by `blob`, with a second key file next to the key file of the database ([decision 0026](../decisions/0026-encrypt-blobs-from-private-upstreams.md)). | `blob` only |
| Config file | a path the operator chooses | settings, and references to secrets, never the secrets | read by `config` at start and at a reload; written only by `mirror config init` |
| CA key | its own file in `tls.ca_dir`, outside the storage folder, protected like the key file of the database | the private key of the CA of mirror. A client that trusts the CA trusts every certificate this key signs. | `certs` only; created at the first start |
| CA certificate | next to the CA key | public: the one file the operator gives to clients. mirror shows its fingerprint at the start. | written by `certs`; `service` gets a copy for the client setup page |
| Server certificate | memory | issued by `certs` at every start and renewed by it; clients keep the same CA certificate | `certs`, used by `server` |
| Database backups | next to the database; `docs/concepts/09-storage-and-cache.md` says where | copies of the database from before a migration, encrypted with the same key ([decision 0030](../decisions/0030-migrations-at-start-after-a-backup.md)) | `store` only |
| Key file | its own file outside the storage folder, at `database.key_file`, mode 0600 | the key of the database | read by `store` at start. `mirror serve` creates it at the first start, when neither the database nor the key file exists; the installer may create it earlier ([decision 0009](../decisions/0009-installer-subcommand.md)). A database without its key file: mirror refuses to start. |

`docs/concepts/09-storage-and-cache.md` defines tables, cache limits, cleanup, and the place of raw metadata
documents. `docs/concepts/07-configuration.md` defines the settings and the default paths.

The database runs in a rollback journal mode, because the encrypting file layer of the driver has no write-ahead log
([its documentation](https://pkg.go.dev/modernc.org/sqlite/vfs/xts)). `store` commits the writes of requests that run
at the same time together, so the audit log entries of many pulls share one commit. No code opens the database file
next to the driver.

A secret has one type in the code. Its text form and its JSON form are always the redacted form, so no call site
can print a secret by mistake.

## Open decisions

The package request runs in `service`, and the audit log is a table in the database
([decision 0027](../decisions/0027-audit-log-in-the-database.md)). Two points stay open:

| Decision | Options | Decided by |
|---|---|---|
| Name constraints on the CA certificate | (a) limit the CA to the names of this mirror; (b) no limit | issue #101, after a test with the real clients: a client that rejects the constraint cannot connect |
| Decoders for xz and zstd, for APT and RPM indexes | (a) a dependency for each; (b) own decoders; (c) only upstreams that also offer gzip | the concepts of the RPM and APT adapters. (c) needs no new code, but the Debian format tells servers to offer only xz. |
