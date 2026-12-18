# API

The rules for the user API and the admin API: which port serves which route, versions, errors, authentication,
lists, changes, and limits. The schema of both APIs is [`api/openapi.yaml`](../../api/openapi.yaml)
([decision 0010](../decisions/0010-admin-api-versioning.md)).

Planned design: no API route exists yet, and the binary serves no port. The terms are defined in
`docs/concepts/01-overview.md`, roles and scopes in `docs/concepts/05-roles-and-auth.md`, reason codes in
`docs/concepts/04-policy-model.md`, and config keys in `docs/use/config-reference.md`.

## Ports and paths

| Port | Default ([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)) | `/api/v1/` | Every other path | Bare `/livez`, `/readyz` |
|---|---|---|---|---|
| repository | 6477 | none | package endpoints `/<type>/<mirror>/<path>` | yes |
| user | 5477 | the user API | the user web UI | yes |
| admin | 4477 | the user API and the admin API | the admin web UI | no |
| metrics | 20477, off | none | one route, defined with issue #109 | no |

- The schema has one `servers` entry for the user port and one for the admin port. An operation of the admin API
  names only the admin port; an operation of the user API names both.
- Everything under `/api/` belongs to the API of the port. Every other path, except the bare health routes, belongs
  to the web UI. With `user.api` or `admin.api` set to `false`, `/api/` answers 404, and with `web_ui` set to
  `false`, the other paths answer 404 ([decision 0015](../decisions/0015-three-ports.md)).
- `admin.api` switches both APIs on the admin port; `user.api` switches only the user API on the user port.
- The user API is also on the admin port, so a script needs one address for everything its scopes allow.
- The admin API never exists on the user port or the repository port
  ([decision 0015](../decisions/0015-three-ports.md)). Where both APIs share a path, the user API has `GET` and the
  admin API the methods that change something, such as `POST /api/v1/mirrors`. On the user port such a method gets
  405 with an `Allow` header. The test in `docs/concepts/06-architecture.md` checks every admin route on the other
  routers.
- The caller's own things are under `/api/v1/me/`. The same things of every user are admin API routes without
  `me`, such as `/api/v1/exemption-requests`.
- The web UIs do not call the API: they call the same operations of the core
  ([decision 0002](../decisions/0002-server-rendered-web-ui.md)). The commands and the terminal UI use the local
  socket, whose format is internal ([decision 0034](../decisions/0034-local-socket-for-commands.md)). The APIs are for
  scripts and monitoring systems.
- The status endpoint is `GET /api/v1/status` on the admin port, with the scope `status.read`
  ([decision 0039](../decisions/0039-alerts-through-a-status-endpoint-and-metrics.md)). It holds the detailed health:
  the state of each check and the active alerts. The admin port has no bare health route
  (`docs/concepts/06-architecture.md`).

### Package endpoints

The package endpoints follow the protocol of each package type and are not part of the schema. As built in
`internal/repoapi`:

| Rule | Behavior |
|---|---|
| Path | `/<type>/<mirror>/<path>`. `<type>` is the word of `docs/use/config-reference.md#levels`, `<mirror>` a mirror name, `<path>` what the protocol asks for |
| Unknown type, or fewer than three `/` | 404 in plain text; the core is not called |
| Method | `GET` and `HEAD`; any other method on a known type gets 405 with `Allow: GET, HEAD` |
| Type and mirror | read from the escaped path, so an encoded `/` cannot move the border to `<path>`; a `%` in either does not match |
| Mirror name | checked against the syntax of `mirrors.<name>`; a wrong one gets the refusal of the adapter with `not-found` |
| `<path>` and query | passed to the core decoded and unparsed; the adapter parses the path, and no upstream is asked for a path it does not know |
| Token | one `Authorization` header, `Bearer <token>` or `Basic` with the token as the password ([RFC 6750](https://www.rfc-editor.org/rfc/rfc6750#section-2.1), [RFC 7617](https://www.rfc-editor.org/rfc/rfc7617#section-2)); two headers or an unreadable one get 401 before the core runs |
| Errors | in the format of the package type, with the reason code (`docs/concepts/04-policy-model.md`), not as problem details |
| Health | `/livez` and `/readyz` are answered by `internal/server` before the router ([decision 0040](../decisions/0040-clients-reach-a-cluster-through-a-load-balancer.md)) |

## Versions

| Change | Within `/api/v1` |
|---|---|
| A new route, a new optional request field, a new field in an answer, a new value of an extensible enum | allowed |
| Removing or renaming a route or a field; another type or meaning of a field; a new required request field; fewer accepted values; another success status; another problem `type` for the same case | not allowed: needs `/api/v2` |

- Clients ignore fields they do not know and accept new values of enums that the schema marks with
  `x-mirror-extensible: true`: reason codes, problem codes, audit kinds, alert kinds, and check names. A client treats
  an unknown decision code as a block.
- `info.version` of the schema is `1.<minor>.<patch>` while the paths are `/api/v1`. An additive change raises the
  minor number.
- A breaking change adds `/api/v2` next to `/api/v1`. Both are served until the sunset date of v1.
- From the release that deprecates v1, or one route of it, every answer of it carries `Deprecation` with the date of
  the deprecation as a structured field date, such as `Deprecation: @1798761600`
  ([RFC 9745](https://www.rfc-editor.org/rfc/rfc9745#section-2.1), section 2.1), and
  `Link: <...>; rel="deprecation"` to the release notes (section 3).
- The same answers carry `Sunset` with the date from which the route is gone, as an HTTP date
  ([RFC 8594](https://www.rfc-editor.org/rfc/rfc8594#section-3), section 3). It is never earlier than the
  `Deprecation` date (RFC 9745, section 4). Both headers are hints for the client (RFC 9745, section 7).
- A deprecated field is marked `deprecated: true` in the schema and stays until the next major version.

## Requests and answers

| Rule | Value |
|---|---|
| Body of a request | `application/json`, UTF-8; a `PATCH` takes `application/merge-patch+json` ([RFC 7396](https://www.rfc-editor.org/rfc/rfc7396)), where `null` removes a value from the database. Another type gets 415 |
| Unknown field, a member name twice, a value of another type | 400: nothing is converted, as in the config file (`docs/concepts/07-configuration.md`). A misspelled field would otherwise leave a value unchanged without a message |
| Unknown query parameter | 400. A misspelled filter would otherwise return every entry |
| Field names | the config key, where one exists: `upstream_private_host`, `cooldown`, `expires`. A setting is named by its full path, such as `types.npm.policy.cooldown` |
| Durations, sizes, percent | strings in the syntax of the config file: `"3d"`, `"50GB"`, `"10%"`. Counts of bytes are integers |
| Times | RFC 3339 in UTC with `Z` ([RFC 3339](https://www.rfc-editor.org/rfc/rfc3339#section-5.6)) |
| Answer | `application/json`, except the CA certificate (`application/pem-certificate-chain`, [RFC 8555](https://www.rfc-editor.org/rfc/rfc8555#section-9.1)) and a quarantined file (`application/octet-stream`) |
| Headers on every answer | `Cache-Control: no-store`, because answers name users, tokens, and addresses; `X-Content-Type-Options: nosniff` |
| Download of a quarantined file | `Content-Disposition: attachment` with the sha256 as the file name; no name from the upstream reaches a header |
| Upstreams | no API call fetches from an upstream. Versions, files, and decisions come from stored metadata and the current policy. The one exception is the test request when a mirror is added (`docs/concepts/02-user-flows.md`, flow 2) |

## Errors

Every error is a problem details object, `application/problem+json`
([RFC 9457](https://www.rfc-editor.org/rfc/rfc9457), [decision 0010](../decisions/0010-admin-api-versioning.md)).

| Member | Content |
|---|---|
| `type` | an absolute URI, one per code, the same on every installation; the form is [open decision 3](#3-form-of-the-problem-type). RFC 9457 recommends absolute URIs and allows URIs that do not resolve (section 3.1.1) |
| `status` | the HTTP status of the answer |
| `title` | a fixed English text per code; it never changes between occurrences (section 3.1.3) |
| `detail` | what happened, why, and what to do ([style](../contribute/style.md#error-messages-and-screen-text)) |
| `code` | extension member: the code that `type` ends in |
| `errors` | extension member of `invalid-request`: one entry per field, with a JSON pointer ([RFC 6901](https://www.rfc-editor.org/rfc/rfc6901)) and a message |
| `existing` | extension member of `already-exists`: the path of the object that has the key |

- A client ignores extension members it does not know (RFC 9457, section 3.2).
- `title`, `detail`, and the codes are not translated: scripts and searches need one fixed text
  (`docs/concepts/06-architecture.md`, `i18n`).
- No answer holds a stack, a database error, a host path the caller did not send, or text of an upstream response
  (RFC 9457, section 5; `docs/concepts/04-policy-model.md`).

| Code | Status | When |
|---|---|---|
| `invalid-request` | 400 | syntax, unknown field or parameter, a value outside its range, a missing `reason` where a change relaxes the policy |
| `unauthenticated` | 401 | no token, an unknown, expired, or revoked token, or a pull token; with `WWW-Authenticate: Bearer` ([RFC 6750](https://www.rfc-editor.org/rfc/rfc6750#section-3)) |
| `forbidden` | 403 | the token lacks a scope the route needs; `detail` names the scope |
| `session-on-api` | 403 | the request carries a session cookie of mirror |
| `own-request` | 403 | the approver made the request, and `policy.approve_own_request` is off |
| `not-found` | 404 | no route, or no object with that name or id; the same code as in `docs/concepts/04-policy-model.md` |
| `method-not-allowed` | 405 | the path exists for other methods; with `Allow` |
| `already-exists` | 409 | an object with the same key exists |
| `wrong-state` | 409 | the action does not fit the state, such as approving a withdrawn request |
| `set-in-file` | 409 | the config file sets this key or entry; `detail` names the key (`docs/concepts/07-configuration.md`) |
| `settings-ignored` | 409 | `database.ignore_settings` is `true` |
| `start-setting` | 409 | the key is a start setting of the node and exists only in the file |
| `not-exemptable` | 409 | the version is served, or blocked with a code that an exemption does not lift; `detail` names the code |
| `release-not-allowed` | 409 | `policy.allow_malware_release` is off, or the feed does not list the version |
| `pinned` | 409 | the blob is pinned, or `cache.mode` would become `off` while the mirror has pins |
| `precondition-failed` | 412 | `If-Match` does not match the current `ETag` |
| `request-too-large` | 413 | the body is over the limit |
| `unsupported-media-type` | 415 | the body is not JSON, or a `PATCH` is not a merge patch |
| `precondition-required` | 428 | a change without `If-Match` |
| `rate-limited` | 429 | over the rate limit; with `Retry-After` |
| `internal` | 500 | a bug; the log has the details, the answer has none |
| `upstream-check-failed` | 502 | the test request of a new mirror got an answer that is not the protocol of its package type |
| `upstream-unavailable` | 502 | the test request timed out or failed at TLS; code of `docs/concepts/04-policy-model.md` |
| `setup-mode` | 503 | no user exists yet ([flow 1](02-user-flows.md#1-first-start-and-setup)) |
| `no-quorum` | 503 | the node cannot reach a majority, so it cannot commit a change; code of `docs/concepts/04-policy-model.md` |
| `audit-unavailable` | 503 | the audit log entry of a change cannot be written; nothing changed |
| `unavailable` | 503 | the database cannot be read while a credential is checked (`docs/concepts/05-roles-and-auth.md`) |

The reason codes of decisions are not errors of the API: a blocked version is a successful answer whose `decision`
holds the code.

## Authentication

| API | Credential | Scopes |
|---|---|---|
| user API, on the user port and the admin port | API token, `mirror_api_<id>_<secret>` | `packages.read`, `exemptions.request` |
| admin API, admin port only | API token | the scope each operation names in the schema |
| status endpoint | API token | `status.read` |
| package endpoints | pull token | `pull`, not in the schema |

- The token goes in the `Authorization` header as a bearer token, or as the password of Basic authentication; never
  in the query (`docs/concepts/05-roles-and-auth.md`). The schema names one scheme, `apiToken`, and lists the scopes of
  each operation in its security requirement, which OpenAPI 3.1 allows for every scheme type
  ([Security Requirement Object](https://spec.openapis.org/oas/v3.1.1.html#security-requirement-object)). Several
  requirements on one operation mean that any one of them is enough.
- A token does what its scopes say and no more, on both ports. A personal token never does more than its owner may
  do at that moment.
- The API reads no cookie. A request on an API route that carries a session cookie of mirror is refused with
  `session-on-api`: a browser sent it, and the API is for scripts. A web UI route refuses an API token.
- The admin web UI shows the status after a login; the status endpoint of the API takes only a token.
- While no user exists, every API route answers `setup-mode`. Setup runs in the setup wizard or with
  `mirror user add` ([flow 1](02-user-flows.md#1-first-start-and-setup)).
- No route reads or changes a password, creates or rotates a token, or changes login settings. 05 keeps them for a
  logged-in person and the local socket: no token holds `users.write`, `tokens.write`, or `auth.write`, and the
  actions on one's own password, sessions, and tokens have no scope. Read routes for users, tokens, and sessions are
  [open decision 1](#1-users-tokens-and-sessions-in-the-api).

### Cross-origin requests

| Route | Rule |
|---|---|
| API | no ambient credential: the token is in a header that a browser does not add by itself, and cookies are refused. [`http.CrossOriginProtection`](https://pkg.go.dev/net/http#CrossOriginProtection) still wraps every route of the port, as `docs/concepts/05-roles-and-auth.md` says. A script sends neither `Sec-Fetch-Site` nor `Origin`, and the type lets such a request through ("Requests without Sec-Fetch-Site or Origin headers are currently assumed to be either same-origin or non-browser requests") |
| Web UI | the session cookie of the port. Every rule of the section "Sessions" in `docs/concepts/05-roles-and-auth.md` applies: `http.CrossOriginProtection` without trusted origins or bypass patterns, a request with a cookie and neither header is refused, no state change by `GET`, `HEAD`, or `OPTIONS` |
| Both | no CORS headers, so a page of another origin, the other port included, cannot read an answer |

## Lists

```text
GET /api/v1/audit?package=axios&version=1.14.1&limit=100
GET /api/v1/audit?package=axios&version=1.14.1&limit=100&cursor=<next_cursor of the page before>
```

| Rule | Value |
|---|---|
| Answer | `{"items": [...], "next_cursor": "..."}`; no `next_cursor` on the last page |
| Page size | `limit`, 100 by default, 1 to 500. A value outside gets 400, not a smaller page |
| Cursor | opaque; it holds the sort key and the id of the last item. It is valid only with the filters and the sort it was made for; with others it gets 400 |
| Order | `sort` names one field from the list the schema allows for that route; `-` in front sorts descending. Ties are broken by the id, so a page never repeats or skips an item that existed when the first page was read |
| Filters | named query parameters, exact match; `prefix` for a name prefix; `since` and `until` for a time range, `since` included and `until` excluded |
| Total count | none: counting the audit log costs as much as reading it |

The audit log sorts by time and then by node and sequence number (`docs/concepts/06-architecture.md`), newest first
by default.

## Changes

| Step | Rule | Source |
|---|---|---|
| Read | every answer with one object carries a strong `ETag`. It comes from the applied index of the last command that changed the object, so every node of a cluster sends the same value for the same state | [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110#section-8.8.3), section 8.8.3 |
| Change | `PATCH`, `DELETE`, and every action such as `approve` need `If-Match` with that value. `If-Match: *` is refused | section 13.1.1 |
| Stale value | 412 `precondition-failed`; nothing changed. The client reads again and decides again | section 15.5.13 |
| No `If-Match` | 428 `precondition-required` | [RFC 6585](https://www.rfc-editor.org/rfc/rfc6585#section-3), section 3 |
| Create | `POST` to the list, 201 with `Location`, `ETag`, and the object. Every object has a natural key (a mirror its name, an entry its level, package, and version, an exemption request its requester, mirror, package, and version), so a repeated `POST` gets 409 `already-exists` and creates nothing twice | section 10.2.2 |
| Delete | 204; a second `DELETE` gets 404. Evicting a blob takes no `If-Match`: a blob is node state and has no `ETag` | section 9.2.2 |

- A change runs the seven steps of `docs/concepts/06-architecture.md`: the change and its audit log entry are one
  transaction. A 2xx answer means the change is committed. On several nodes the write is passed to the leader
  ([decision 0040](../decisions/0040-clients-reach-a-cluster-through-a-load-balancer.md)); issue #110 defines when
  another node shows it.
- A key or an entry from the config file is read only: a change gets `set-in-file`
  ([which value wins](07-configuration.md#which-value-wins)).
- A change that relaxes the policy needs `reason` in the same request
  ([decision 0017](../decisions/0017-operators-set-their-policy.md)). For settings this is the key `policy.reason` of
  the same level.
- Settings are one object, `/api/v1/settings`, with one member per key, read with `GET` and changed with a merge
  patch. Every key needs the scope that owns its table: `policy.write` for a `policy` table at any level, `[feed]`,
  and `[update]`; `cache.write` for a `cache` table; `mirrors.write` for the keys of a mirror outside those two
  tables, which `updateMirror` changes too. The keys of `[oidc]` and `[auth]` need `auth.write`, which no token holds,
  so they change only in the admin web UI and the config file. Start settings of the node are read only. The answer
  of `GET` gives every key its value, its source (`default`, `file`, or `database`), its kind (`node` or `agreed`),
  and its class (`live`, `reload`, or `restart`), as `mirror config show` does.
- The lists that are merged by entry (`docs/concepts/07-configuration.md`) are routes of their own: deny entries,
  allow entries, private namespaces, exemptions, releases of reported versions, and pins. An entry is added and
  removed, never edited, except the expiry of an exemption, which can only move earlier.
- A new mirror takes its `policy` and `cache` tables in the same request, so it starts with them. Later changes to
  them go through the settings.

## Limits

| Limit | Value | Source |
|---|---|---|
| Request body | 1 MiB; more gets 413 | `MaxBodyBytes` in `internal/server`, which every port has |
| Request headers | 64 KiB | `MaxHeaderBytes` in `internal/server` |
| Time to read the headers, the whole request | 10 seconds, 60 seconds | `internal/server` |
| Time for one API call | 30 seconds, then 503 `unavailable` | starting value |
| Page size | 500 | starting value |
| Text of a `reason` | 1 to 1000 characters | starting value |
| Requests per API token | 20 per second, bursts of 100; more get 429 with `Retry-After` ([RFC 9110](https://www.rfc-editor.org/rfc/rfc9110#section-10.2.3), section 10.2.3; [RFC 6585](https://www.rfc-editor.org/rfc/rfc6585#section-4), section 4) | starting value |
| Requests per client address that fail with 401 | 10 per minute; more get 429 until the minute has passed | starting value |

The starting values are [open decision 6](#6-starting-values). The request limits of the repository port are not
part of this page.

## What is never returned

| Value | Instead |
|---|---|
| A token | only in the answer that creates it: the web UI page and the command (`docs/concepts/05-roles-and-auth.md`). Later answers carry its id and name |
| Hash of a token, a password, a session id, or the break-glass secret | nothing; no answer has a field for them |
| Session id | a session is named by a separate id that cannot be used as a cookie |
| `mirrors.<name>.upstream_secret`, `oidc.client_secret` | the field is write only; an answer has `upstream_secret_set: true`, and the settings show `(set in the database)` or the reference, which names a file or a variable and not the secret |
| Old and new value of a secret in an audit log entry | `(secret)` |
| CA key, database key, setup code | nothing; no route reads them (`docs/concepts/03-security-defaults.md`) |
| Text of an upstream response | nothing; an error names the upstream host and the code |
| Client address | only in audit log entries and sessions, with `audit.read` or the scope of the session route |

## Contract tests

The schema is the source of truth, and code follows it
([decision 0010](../decisions/0010-admin-api-versioning.md)).

| # | Test | Fails when |
|---|---|---|
| 1 | Routes against the schema. `userapi` and `adminapi` each export their table of method, pattern, and operation id; the test builds the routers as `cmd/mirror` does and compares both tables with the operations in the schema, per port | a route has no operation, or an operation has no route, on a port |
| 2 | Ports. The test of `docs/concepts/06-architecture.md` sends every admin route to the repository, user, and metrics routers | a handler answers instead of 404 or 405 |
| 3 | Answers. For every operation a handler test with a fake core sends a valid request and the documented failures, and validates status, content type, headers, and body against the schema | an answer has a field, a status, or a problem code that the schema does not have, or misses a required one |
| 4 | Problems. Every code in the table of [Errors](#errors) is in the schema, and every problem an answer carries has a `type` from that list | a code without a type, or the other way round |
| 5 | Scopes. Every operation names its scopes, and the test calls it with a token that has every scope but those | the call does not get 403 `forbidden` |
| 6 | Secrets. A test creates objects with known secrets and scans every answer of every operation for them | a secret, a token, or a hash appears |
| 7 | Changes. Every `PATCH`, `DELETE`, and action is sent without `If-Match` and with a stale one | another answer than 428 or 412, or a change |
| 8 | Flows. The table below, as a test that runs each flow against the handlers | a step has no operation |
| 9 | The schema itself: references resolve, operation ids are unique, every path parameter is declared, and the file uses only the YAML subset of [open decision 4](#4-how-go-code-reads-the-schema) | a finding |

### The user flows through the API

| Flow of `docs/concepts/02-user-flows.md` | Operations |
|---|---|
| 1. First start and setup | none: the setup wizard or `mirror user add`; the API answers `setup-mode` until then |
| 2. Add an upstream as a mirror | `createMirror` (with the test request), `getMirror`, `listMirrors`, `updateSettings` for a later policy change |
| 3. Connect a client | `getClientSetup`, `getCaCertificate`. Tokens: web UI or `mirror token create`, see [open decision 1](#1-users-tokens-and-sessions-in-the-api) |
| 4. A version is blocked | `getVersion`, `createMyExemptionRequest`, `listMyExemptionRequests`, `listExemptionRequests`, `approveExemptionRequest` or `rejectExemptionRequest` |
| 5. Incident response | `getPackage`, `listVersions`, `createDenyEntry`, `listAuditEntries`, `listQuarantinedFiles`, `getQuarantinedFileContent`. Revoking a token: web UI or `mirror token revoke` |
| 6. Headless operation | `listAuditEntries`, `getStatus`, `listAlerts`, `acknowledgeAlert`, `getStorage`, `evictBlob`, `listSettings` |

## Open decisions

### 1. Users, tokens, and sessions in the API

05 says that no token holds `users.write`, `tokens.write`, or `auth.write`, and that a session cookie is refused on
API routes. 07 lists the admin API as a way to end a session and to change users and tokens.

| Option | Trade-off |
|---|---|
| a. No route for users, tokens, sessions, or login settings, as 05 says | the strictest; a monitoring system cannot list tokens near their expiry, and the 14-day alert of 05 has to do that |
| b. Read routes only, under two new scopes `users.read` and `tokens.read` that only the role admin has; changes stay in the web UIs and on the local socket | a SIEM can match audit entries to users and list tokens; a leaked token with these scopes reveals user names, roles, token names, and client addresses of sessions, and no secret |
| c. Routes that change users and tokens, with a session cookie | breaks the rule of 05 that each credential works in one place |

Recommendation: b. The schema holds the read routes of b, marked `x-mirror-open-decision: 1`, and the shapes of a
user, a token, a new token, and a session, which the web UIs and the commands show the same way. With a, the routes
go and the shapes stay; 07 then needs the rows "End a session" and "Database" corrected.

### 2. Scopes that 05 does not name

| Action | Proposal | Reason |
|---|---|---|
| Acknowledge an alert | a new scope `alerts.write`, for security admin and admin | `status.read` reads; acknowledging hides an alert from every admin, which a monitoring token must not do |
| Read the settings | `status.read` | every value is free of secrets, and the security admin needs them to judge an alert |
| Read the lists of the admin API: entries, exemptions, releases, pins, quarantine, storage | the scope that changes the list; for storage also `status.read` | no new read scope per list |

Recommendation: as proposed. The schema uses these scopes now; 05 gets the rows with the decision.

### 3. Form of the problem type

| Option | Trade-off |
|---|---|
| a. `https://github.com/tobias-nawa/mirror/blob/main/docs/use/api-problems.md#<code>`, a page with one heading per code | resolves to a description; ties the identity of every problem to the repository host, and moving the repository breaks every `type` |
| b. A domain of the project, `https://<domain>/problems/<code>` | stable and owned; the project has no domain yet |
| c. `about:blank` and only the `code` member | no URI to own; RFC 9457 then means "no semantics beyond the status code", so the code is no longer the identity |

Recommendation: a, until the project has a domain; the switch to b is a breaking change and waits for `/api/v2`. The
schema uses form a.

### 4. How Go code reads the schema

The contract tests need the schema in Go, and the standard library has no YAML parser and no JSON Schema validator.

| Option | Trade-off |
|---|---|
| a. Own code for a strict YAML subset (block maps and lists, plain and double-quoted scalars, one-line lists of scalars, comments; no anchors, tags, or text blocks), and a validator for the JSON Schema keywords the schema uses | no dependency, the same path as the config file ([decision 0020](../decisions/0020-config-file-format.md)); two readers of our own to test and fuzz |
| b. The file in JSON syntax, which is YAML too; read with `encoding/json` | no parser to write; the file is harder to review, and the license header needs a line the test cuts off |
| c. A YAML module and a validator module | least code; two dependencies in the test tree |

Recommendation: a. The schema is written in that subset today, and gate 9 checks it.

### 5. Package names with a `/`

npm scopes and Go module paths have a `/`: `@acme/billing-client`, `golang.org/x/crypto`.

| Option | Trade-off |
|---|---|
| a. One path segment, the `/` written as `%2F`: `/api/v1/mirrors/golang/packages/golang.org%2Fx%2Fcrypto` | the Go router keeps `%2F` inside a segment ([ServeMux](https://pkg.go.dev/net/http#ServeMux)); a reverse proxy that decodes `%2F` breaks these routes, and the port in mode `proxy` depends on it |
| b. A query parameter: `/api/v1/mirrors/golang/versions?package=golang.org/x/crypto` | no proxy changes it; the routes no longer name the object in the path |

Recommendation: a, with the proxy setting in the docs of mode `proxy`. The schema uses a.

### 6. Starting values

Page size, `reason` length, call time, and the rate limits in [Limits](#limits) have no source. Open: the values,
whether they become keys of the config file, and how long `/api/v1` stays after `/api/v2` ships. Recommendation:
fixed values until a measurement shows the need for a key, and at least 12 months, or two releases, whichever is
longer, between `Deprecation` and `Sunset`.
