# API problems

Every error of the user API and the admin API is a problem details object
([RFC 9457](https://www.rfc-editor.org/rfc/rfc9457)). Its `type` is the address of one heading on this page, such as
`https://github.com/tobias-nawa/mirror/blob/main/docs/use/api-problems.md#not-found`, and its `code` is the name of
that heading. Within `/api/v1` the headings and their anchors never change
([decision 0065](../decisions/0065-problem-types-under-the-repository-address.md)). The rules behind the codes are in
[the API concept](../concepts/08-api.md#errors).

The first routes exist: `getMe` and `getCaCertificate` on the user port and the admin port; `getStatus`,
`listUsers`, `getUser`, `listTokens`, `getToken`, `listAuditEntries`, `getAuditEntry`, `verifyAuditChain`, and
`getAuditVerification` on the admin port. The other operations of `api/openapi.yaml` are planned.

## invalid-request

400. The request is not valid: its syntax, an unknown field or query parameter, a value outside its range, a text
that the audit log refuses, a missing `reason` where a change relaxes the policy, a key of the type path, or an export
of more than 1,000,000 entries. `errors` names each field. Fix the request and send it again.

## secret-reference-refused

400. A secret field holds a value that starts with `file:` or `env:`. Through the API a secret is always the secret
itself; mirror never reads a file or a variable of the host because a request names it. Send the secret, or set the
reference in the config file.

## unauthenticated

401. No token, an unknown, expired, or revoked token, or a pull token. Send an API token in the `Authorization`
header.

## forbidden

403. The token lacks a scope that the operation needs; `detail` names the scope. Use a token with that scope.

## session-on-api

403. The request carries a session cookie of mirror, or a `Cookie` header with a part without a name or without any
part. The API takes only tokens; send the request without cookies.

## own-request

403. The approver made the request, and `policy.approve_own_request` is off. Another person approves it.

## cross-origin

403. A browser sent the request from another origin (`Sec-Fetch-Site` or `Origin`). The API is for scripts; a page
of another site cannot call it.

## not-found

404. No route, or no object with that name or id. A job that another node runs is also not found here: ask the node
that started it.

## method-not-allowed

405. The path exists for other methods; `Allow` names them. On the user port, a method of the admin API gets this
code.

## already-exists

409. An object with the same key exists; `existing` is its path. Read it instead of creating it again.

## wrong-state

409. The action does not fit the state of the object, such as approving a withdrawn request. Read the object again.

## set-in-file

409. The config file sets this key or entry; `detail` names the key. Change the file and reload it.

## settings-ignored

409. `database.ignore_settings` is `true`, so settings in the database are not used and cannot change.

## start-setting

409. The key is a start setting of the node and exists only in its config file.

## not-exemptable

409. The version is served, or blocked with a code that an exemption does not lift; `detail` names the code.

## version-not-seen

409. mirror holds no record of the version: no publish time, no hash record, and no sight from an earlier pull, so
it cannot tell what an exemption would lift. Pull a file of the version once: the pull is blocked and records the
version, when the upstream lists it. Then ask again.

## release-not-allowed

409. `policy.allow_malware_release` is off, or the feed does not list the version.

## pinned

409. The blob is pinned, or `cache.mode` would become `off` while the mirror has pins. Remove the pin first.

## job-running

409. A chain check already runs on this node; `existing` is its path. Read its result, then start another.

## too-many-entries

409. The deny list or the allow list holds 10000 entries of the database on this package type or this mirror.
Remove entries that are no longer needed, or write a name prefix that covers several packages.

## precondition-failed

412. `If-Match` does not match the current `ETag`: the object changed since it was read. Read it again and decide
again.

## request-too-large

413. The body is larger than 1 MiB.

## unsupported-media-type

415. The body is not JSON, or a `PATCH` is not a merge patch (`application/merge-patch+json`).

## precondition-required

428. A change without `If-Match`. Read the object and send its `ETag`.

## rate-limited

429. Too many requests for this token or this client address, or too many exports at once. Wait for the seconds in
`Retry-After`.

## internal

500. A bug in mirror. The log of the node has the details; the answer has none.

## upstream-check-failed

502. The test request of a new mirror got an answer that is not the protocol of its package type. Check the upstream
address and the type.

## upstream-unavailable

502. The test request of a new mirror timed out or failed at TLS. Check that mirror can reach the upstream.

## setup-mode

503. No user exists yet. Finish the setup in the setup wizard or with `mirror user add`.

## no-quorum

503. The node cannot reach a majority of the cluster, so it cannot commit a change. Try another node or wait.

## audit-unavailable

503. The audit log entry of the change cannot be written, so nothing changed.

## auth-unavailable

503. The database cannot be read while the credential is checked, so mirror cannot tell whether the token is valid.
The request is refused, never let through.

## node-unreachable

503. The node that runs a job cannot be reached from the node that got the request. Ask again later, or ask the
node that the answer of the start named.

## unavailable

503. The call ran past its time limit of 30 seconds. Ask for less, such as a shorter time range or a smaller page.
