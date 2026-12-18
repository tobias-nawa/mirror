# Architecture

Which package owns what, which package may import which, and where each control acts on a request. This page describes
the planned design; today the binary only prints its version.

The terms are defined in `docs/concepts/01-overview.md`. One word is local to this page: the core is
`internal/service`.

## Packages

All server code is under `internal/`. `cmd/mirror` holds `main` and the command line: `mirror serve` loads the
config, builds every package, gives each one its settings, and starts the two servers.

| Package | Owns | Must not |
|---|---|---|
| `config` | reading and checking the config file, the built-in defaults | read the database, open a connection, print the value of a secret |
| `store` | the database: schema, migrations, every query, encryption of secret fields | offer a way to change or delete an audit entry |
| `blob` | the storage folder: files named by the sha256 of their content, temporary file, hash, rename, check before every read, eviction, quarantine | take a file name or a path from a caller |
| `upstream` | every outbound connection, to upstreams, the feed, and the OIDC provider: the SSRF-safe HTTP client, HTTPS only, address check on each connection and redirect, size and time limits, attaching upstream credentials | parse package metadata, or send a credential to a host other than the one it belongs to |
| `policy` | the decision for one version: serve or block, with the reason | do I/O, read the clock, import a package of mirror |
| `ecosystem` | the adapter interface and the types of a package request | know a single package type |
| `ecosystem/<type>` | one adapter each: `gomod`, `pypi`, `npm`, `oci`, `cargo`, `maven`, `nuget` | open a connection, write a file, decide policy |
| `ecosystem/distro` | what the Linux distribution formats share: signed metadata passed through, the list of files and checksums | the same as an adapter |
| `ecosystem/distro/<format>` | one adapter each: `rpm`, `apt`, `apk`, `pacman` | the same as an adapter |
| `audit` | the audit log: the event types and the one function that appends | change or remove an event, record a secret |
| `feed` | fetching the malware feed, and the answer to "is this version reported" | decide: it reports, `policy` decides |
| `auth` | users, password hashes, roles, tokens, sessions, OIDC login: who is calling and what may they do | register a route, keep a password or a token readable |
| `service` | every operation: the package request, the admin operations, the background jobs (feed update, cache cleanup, check of stored files). It alone calls `auth` and writes the audit log. | render HTML or JSON, name a concrete adapter |
| `repoapi` | the routes of the repository port, its limits on request size and rate, and the interface with the one function through which it reaches the core | change a setting, import any package but `ecosystem` |
| `adminapi` | the routes of the admin API under `/api/v1`, metrics, detailed health | hold logic: one route calls one operation of `service` |
| `web` | the web UI: handlers, templates, embedded static files | hold logic, or build HTML outside `html/template` |

## Layer rules

The table is the content of the planned test `internal/layers_test.go`. A package may import only the packages in its
row. Every row names only rows above it, so the table has no cycle.

| Package | May import | Attack or failure the row prevents |
|---|---|---|
| `config` | nothing | |
| `store` | nothing | |
| `blob` | nothing | |
| `upstream` | nothing | |
| `policy` | nothing | a decision that depends on anything but its input: a version gets the same decision on every path |
| `ecosystem` | nothing | |
| `ecosystem/<type>` | `ecosystem` | code that parses hostile input gets a path to the network, the disk, the database, or the policy |
| `ecosystem/distro` | `ecosystem` | the same |
| `ecosystem/distro/<format>` | `ecosystem`, `ecosystem/distro` | the same |
| `audit` | `store` | |
| `feed` | `store`, `upstream` | a feed update that is pointed at an internal address |
| `auth` | `store`, `upstream` | a login that is pointed at an internal address |
| `repoapi` | `ecosystem` | an admin operation, a user or token function, or a database call linked into the repository port |
| `service` | `config`, `store`, `blob`, `upstream`, `policy`, `ecosystem`, `audit`, `feed`, `auth` | |
| `adminapi` | `service` | a handler that changes something without the permission check and the audit event |
| `web` | `service` | the same |

- A key is a path under `internal/`. `<type>` and `<format>` match every directory at that depth; a literal row wins.
- A directory under `internal/` without a row fails the test. So does a row without a directory.
- `cmd/mirror` may import every package and passes the core to `repoapi`. No package under `internal/` imports `cmd/`.
- Test files follow the same rows. A test that needs several packages lives next to `layers_test.go`.
- Imports of the standard library and of dependencies are in [Rules a gate can check](#rules-a-gate-can-check).
- The feed and the OIDC provider are not upstreams, and their calls still go through `upstream`. The OIDC provider is
  a host the operator names, so `upstream` allows that exact host on a private address, HTTPS only. This is the
  mechanism of option b in open decision 3 of `docs/concepts/03-security-defaults.md`.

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
// internal/upstream and adds the metadata cache, the limits, and the credentials.
type Fetcher interface {
	Get(ctx context.Context, source, accept string) (io.ReadCloser, error)
}
```

What the core does with the answers:

- It decides for every `Version` through `policy`. An adapter never sees a decision, only `hidden`.
- It fetches a file only when the metadata has a `File` with that `Path`. Any other path is never asked upstream.
- It checks the file against every entry of `Hashes` with the algorithm the entry names, and always computes the
  sha256 for the blob name and the hash record. A file without a hash in the metadata is blocked.
- `Source` is data from the upstream. `upstream` applies its address check to it as to any other URL.

| An adapter never | Attack or failure it prevents | Checked by |
|---|---|---|
| opens a connection or builds an HTTP client | a URL from metadata reaches an internal address without the address check | layer table; gate |
| writes or names a file on disk | a name from metadata leaves the storage directory | gate: no `os` in `internal/ecosystem/` |
| reads rules or decides | the same version is hidden for one package type and served for another | layer table |
| reads the bytes of a package file | a crafted archive is unpacked; the core moves file bytes from `upstream` to `blob` | interface: no method gets them |

### Checked against two package types

| Call | npm ([metadata format](https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md)) | APT ([repository format](https://wiki.debian.org/DebianRepository/Format)) and RPM ([createrepo_c manual](https://github.com/rpm-software-management/createrepo_c/blob/master/doc/createrepo_c.8.in)) |
|---|---|---|
| `Parse` | `left-pad` is metadata of one package; `left-pad/-/left-pad-1.3.0.tgz` is a file | `dists/bookworm/InRelease` and `repodata/repomd.xml` are metadata with no package name; `pool/main/c/curl/curl_7.88.1-10_amd64.deb` is a file |
| `Metadata` | fetches the full form, because only it has `time`; reads `time`, `dist.integrity`, and `dist.tarball` of each version | fetches the document the client named; checks an index against the checksum in the root document (`InRelease`, `repomd.xml`), then reads the path and checksum of every package file |
| `Published` | `time["1.3.0"]` | zero: there is no time per package. These types have no cooldown by default. |
| `Render` | drops hidden versions, points `dist-tags.latest` to a version that is left, rewrites `dist.tarball` to the mirror, builds the abbreviated form when `Form` asks for it | never called: `Rewrites` is false and the bytes go out unchanged, so the signature stays valid. A block acts on the file request only. |
| `Hashes` | one tarball; algorithm and hash from `dist.integrity` | one package file, hash from the index (`SHA256` in an APT `Packages` entry) |

The check added four things to the sketch: an empty `Package`, `Rewrites` with `Raw`, the algorithm of a hash, and
the `Accept` header for `Parse`. Two things stay open: APT and RPM indexes are compressed (see the `compress/*` rule
below), and whether `repodata/repomd.xml` is signed is not verified here.

## Two servers in one binary

`cmd/mirror` starts two `http.Server` values, each with its own listener and router
([decision 0004](../decisions/0004-two-ports.md)).

| | Repository port | Admin port |
|---|---|---|
| Routes from | `repoapi` | `adminapi`, `web` |
| Routes | `/<type>/<name>/...` for every configured mirror, and a bare `/healthz` that answers without a token and carries no information | `/api/v1/...`, the web UI and its static files, metrics, detailed health |
| Callers | package clients; every route but `/healthz` needs a token, unless open decision 1 of `docs/concepts/03-security-defaults.md` changes it | users with a session, scripts with a token |
| Changes settings, users, or tokens | never | yes, through `service` |
| Default address | all addresses; depends on open decision 2 of `docs/concepts/03-security-defaults.md` | loopback |
| TLS, limits, timeouts | its own | its own |
| Browser protection | none: no cookies, no forms | state-changing cross-origin requests are rejected ([`http.CrossOriginProtection`](https://pkg.go.dev/net/http#CrossOriginProtection)) |
| Can be turned off | no | web UI and admin API separately; with both off the port is not opened |
| Where a developer sees a block and asks for an exemption | | open decision in `docs/concepts/02-user-flows.md`: the web UI is on this port |

Admin routes do not exist on the repository port. Three things hold this:

1. The layer table: `repoapi` cannot import `adminapi`, `web`, `service`, or `auth`.
2. A test builds both routers the way `cmd/mirror` does, sends every admin route (the paths of `api/openapi.yaml` and
   the routes of `web`) to the repository router, and expects 404 for each.
3. Neither server uses the default router of `net/http` (see the gate rules).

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
| 1 | Authentication, unless open decision 1 of `docs/concepts/03-security-defaults.md` changes it. Only the limits on request size and rate in `repoapi` come before it. | `auth`, called by `service` | rejected; nothing is parsed or fetched |
| 2 | Permission of the token for this mirror | `auth`, called by `service` | rejected |
| 3 | Only paths the protocol knows | adapter | `not-found`; no upstream is asked |
| 4 | Policy before any upstream request: private namespaces | `policy` | block `private-namespace`; the name is never sent to an upstream |
| 5, 6 | Upstream fetch through the SSRF-safe client: HTTPS only, every redirect checked again, size and time limits, public addresses only unless open decision 3 of `docs/concepts/03-security-defaults.md` changes it | `upstream` | `upstream-unavailable` or `size-limit`: unknown metadata is not served |
| 7 | Policy for the version: all checks, in the order that `docs/concepts/04-policy-model.md` defines. A missing publish time blocks. | `policy` | block with the reason code of the check, in the form `Refuse` gives it |
| 8 | Upstream fetch of the file, same client. Only a file the metadata names. | `upstream`, then `blob` | `upstream-unavailable`, `size-limit`, or `storage-full` |
| 9 | Hash check against the upstream metadata and against the hash record. The first sight writes the hash record. | `service` compares what `blob` computed | `download-mismatch`; against the hash record: block `hash-mismatch` and an alert, with no override |
| 10 | Blob store: the hash is checked before the file is handed out ([decision 0011](../decisions/0011-local-cache-and-safety-rules.md)) | `blob` | `quarantined`, or the repair that `docs/concepts/09-storage-and-cache.md` defines |
| 11 | Audit log entry, written before the first byte is sent | `audit`, called by `service` | `audit-unavailable`; nothing is sent |

- No byte leaves before steps 10 and 11 passed. mirror does not pass a file through while it downloads it.
- A cached file skips steps 8 and 9. Steps 1 to 7, 10, and 11 run on every request.
- A metadata request runs steps 1 to 7 with a decision for every version, then `Render` hides the blocked ones.

## One admin change

An admin adds an exemption for `left-pad 1.3.0`.

```mermaid
flowchart TD
    W["web UI form"] --> S
    J["admin API request"] --> S
    K["command line"] --> S
    S["service runs one operation"] --> P1["1 auth says who is calling"]
    P1 --> P2["2 auth says the role may do this"]
    P2 --> P3["3 the input is valid"]
    P3 --> P4["4 the config file does not fix this setting"]
    P4 --> T["5 one database transaction writes the change and the audit log entry"]
    T --> R["6 the caller gets the result as HTML or JSON or text"]
```

- A step that fails stops the operation: nothing is written, and the caller gets the reason.
- Web UI, admin API, and command line call the same operation
  ([decision 0007](../decisions/0007-config-file-equal-to-web-ui.md)). How a command on the host is authorized is
  open decision 3 of `docs/concepts/05-roles-and-auth.md`.
- Step 5 is one transaction, so no change exists without its audit event (depends on the open decision on the log).
- The change is live for the next package request, without a restart.

## Rules a gate can check

All rules in this section are proposed. They apply to `cmd/` and `internal/`, not to `tools/`.

| Proposed rule | Rule in [AGENTS.md](../../AGENTS.md) | Attack or failure it prevents | Holds as written |
|---|---|---|---|
| No `import "C"`, no `unsafe` | 7; `unsafe` backs 4 | a build that needs a C compiler; a parser bug that becomes memory corruption | yes, for the code of this repository |
| `os/exec` only in the installer package (planned, [decision 0009](../decisions/0009-installer-subcommand.md)) | 4, 7 | a crafted name or file that ends up in a command line | yes; the installer package gets its rows on this page when it is designed |
| HTTP clients and dialers only in `internal/upstream` | 4 | a second client that skips the address check and reaches `127.0.0.1` or `169.254.169.254` | no, see 1 |
| `database/sql` only in `internal/store` | none directly: [decision 0003](../decisions/0003-sqlite-encrypted-store.md); backs 6 | a second SQL path that reads a secret field without its encryption | yes; the driver import is held to `store` too |
| No `archive/*` and no `compress/*` for upstream content | 4 | archive entries that leave the directory; a small file that expands until disk or memory is full | `archive/*` yes, with one open case; `compress/*` no, see 2 |
| No `InsecureSkipVerify` | 1, 4 | someone on the network path replaces the metadata and the hashes in it, and the hash check passes | yes, in tests too: a test server brings a client that trusts it |
| No `text/template` for HTML | 4 | a package description from an upstream runs as script in the browser of an admin | no, see 3 |
| No default router: no `http.DefaultServeMux`, `http.Handle`, `http.HandleFunc`, no import of `net/http/pprof` or `expvar` (added here) | 5 | an import [registers debug routes](https://pkg.go.dev/net/http/pprof) on the default router, and they appear on the repository port | yes |
| No `os`, `net`, `net/http`, `path/filepath` in `internal/ecosystem/` and `internal/policy` (added here) | 4 | the same as the layer rows for adapters and `policy`, for the standard library | yes |

The narrow forms:

1. HTTP clients. Both servers import `net/http` and `net`, so the gate matches names: `http.Client`, `http.Transport`,
   `http.DefaultClient`, `http.DefaultTransport`, `http.Get`, `http.Head`, `http.Post*`, `httputil.ReverseProxy`,
   `net.Dial*`, `net.Resolver`, `net.Lookup*`, `tls.Dial*`. Test files are exempt: a test talks to its own test server.
2. Decompression. The gate matches reader constructors such as `gzip.NewReader`, `zip.NewReader`, and
   `tar.NewReader`; compressing a response for a client is not unpacking. Four cases:
   - `net/http` decodes a gzip response by itself when it asked for gzip
     ([`Transport.DisableCompression`](https://pkg.go.dev/net/http#Transport)), and no import shows it. `upstream`
     turns this off or counts the decoded bytes against the size limit.
   - APT clients must support xz for indexes, and RPM metadata can be bz2, gz, zck, zstd, or xz (sources in the
     adapter check). An adapter needs the index to learn the checksum of a package file. Narrow form: `compress/*`
     readers only in one function of `internal/ecosystem/distro`, which decodes a metadata index in memory up to a
     size limit. The [standard library](https://pkg.go.dev/compress) of Go 1.27 has no xz and no zstd reader.
   - The Go checksum database hashes the files inside a module zip, not the zip bytes
     ([`dirhash.Hash1`](https://pkg.go.dev/golang.org/x/mod/sumdb/dirhash#Hash1)). Checking a module against it
     means reading zip entries. This is the open case of `archive/*`; it is settled before the Go adapter is built.
   - The malware feed needs no archive: the [OSV export](https://google.github.io/osv.dev/data/) has single records.
3. Templates. A gate cannot see what is HTML. Narrow form: no `text/template` in `cmd/` and `internal/`, and no
   conversion of a value that is not a constant to `template.HTML`, `template.JS`, `template.CSS`, or `template.URL`.

## Where state lives

| State | Where | What | Read and written by |
|---|---|---|---|
| Database | one encrypted SQLite file outside the storage folder ([decision 0003](../decisions/0003-sqlite-encrypted-store.md)) | settings that are not in the config file: mirrors, policies, lists, exemptions; users, roles, tokens; upstream credentials; hash records; parsed metadata; the list of blobs with size, last use, pin, and quarantine; feed entries; the audit log (open decision) | `store` only |
| Blob files | the storage folder | package files, files that are being downloaded, quarantined files | `blob` only |
| Config file | a path the operator chooses | settings, and references to secrets, never the secrets | read by `config` at start; written only by `mirror config init` |
| Key file | its own file outside the storage folder, mode 0600 | the key of the database | read by `store` at start. `mirror serve` creates it at the first start, when neither the database nor the key file exists; the installer may create it earlier ([decision 0009](../decisions/0009-installer-subcommand.md)). A database without its key file: mirror refuses to start. |

Tables, cache limits, cleanup, and the place of raw metadata documents are defined in
`docs/concepts/09-storage-and-cache.md`; the settings and the default paths are defined in
`docs/concepts/07-configuration.md`.

## Open decisions

| Decision | Options | Recommendation |
|---|---|---|
| Where the package request runs | (a) in `service`, reached by `repoapi` through an interface, as written above; (b) a package of its own below `service`; (c) in `repoapi` | (a): the package detail screen needs the same decisions, and no package is added. (b) is equal in safety and adds one package. (c) puts the core into an HTTP package. |
| Where the audit log is stored | (a) a table in the database; (b) an append-only file next to it | (a): one transaction for a change and its event, encrypted, searchable after an incident. (b) survives a lost database but needs its own search and encryption. |
| OIDC: a library or own code | open decision 1 of `docs/concepts/05-roles-and-auth.md` | Whichever is chosen takes its HTTP client from `upstream`. A library that builds its own client breaks the rule on HTTP clients and cannot be used. |
| xz and zstd for APT and RPM indexes | (a) a dependency for each; (b) own decoders; (c) only upstreams that also offer gzip | none yet: decide before the RPM and APT adapters are built. (c) needs no new code, but the Debian format tells servers to offer only xz. |
| Encryption of cached files | open decision in `docs/concepts/09-storage-and-cache.md` | Every option lives in `blob`; no row of the layer table changes. |
