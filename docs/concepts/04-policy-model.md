# Policy model

How mirror decides whether a version is served. This is the planned design; the binary only prints its version today.
The terms are defined in `docs/concepts/01-overview.md`.

## Order of checks

mirror walks checks 0 to 8 for one version of one package on one mirror. The first check that gives a result ends the
walk. Every decision is serve or block and has exactly one [reason code](#reason-codes).

| # | Check | Input | Result | Lifted by |
|---|---|---|---|---|
| 0 | Policy | the stored policy of the mirror | it cannot be read, or a later check cannot finish: block `policy-unavailable` | nothing |
| 1 | Private namespace | package name; the private namespaces of the package type | the name matches: block `private-namespace`, and mirror sends no request to the upstream | nothing |
| 2 | Deny list | package name, version; the deny entries of the package type and of the mirror | an entry matches: block `deny-list` | nothing |
| 3 | Malware feed | package name, version; the feed entries; the time of the last feed read | the version is listed: block `malware`, and its cached files go to quarantine. Not listed, and the feed data is missing or older than the maximum feed age: block `feed-unavailable` | nothing |
| 4 | Hash | the hash in the upstream metadata; the hash record | the upstream states no hash: block `hash-missing`. A hash record exists and differs: block `hash-mismatch` and raise an alert | nothing |
| 5 | Allow list | package name, version; the allow entries of the package type and of the mirror | an entry matches: serve `allow-list` | |
| 6 | Exemption | package name, version; the exemptions of the mirror; the current time | an exemption that has not expired matches: serve `exemption` | |
| 7 | Publish time | the publish time in the upstream metadata | there is none: block `publish-time-missing` | allow list, exemption, dry run |
| 8 | Cooldown | publish time; the effective cooldown; the current time | the age is below the cooldown: block `cooldown-active`. Otherwise: serve `ok` | allow list, exemption, dry run |

- Checks 5 to 8 are the age checks. They run only when the effective cooldown of the mirror is greater than 0. OCI
  images and Linux distribution packages have no cooldown
  ([decision 0005](../decisions/0005-default-cooldown.md)), so their walk ends after check 4 with serve `ok`.
- The age is the current time minus the publish time, on the server clock in UTC, counted in seconds. One day is
  24 hours. A version is served from the second its age equals the cooldown. A publish time in the future gives a
  negative age and is blocked the same way.
- The decision is computed for every request from the current inputs. It is made for a version list and again for a
  file request, because a client with a lockfile asks for the file without asking for the list.
- Check 4 compares hashes whenever the upstream metadata is read. Before a file is served, its bytes are compared with
  the hash in the upstream metadata and with the hash record. Bytes that match the upstream metadata and differ from
  the hash record are a `hash-mismatch`. Bytes that differ from the upstream metadata are a failed download:
  `docs/concepts/09-storage-and-cache.md` defines the write path.
- Check 4 reads every file of the version. `hash-missing` blocks the file that has no hash. `hash-mismatch` blocks
  every file of the version for as long as the upstream states or sends a hash that differs from the hash record. No
  response of an upstream replaces a hash record.
- Where a package type gives the publish time per file, as PyPI does with `upload-time`, checks 7 and 8 decide per
  file. A file added later to an old version starts its own cooldown, and the older files stay served.
- A list entry names a package or one exact version. A deny entry and a private namespace can also be a name
  prefix. There are no version ranges. How names are normalized and where a prefix may end is decided in the adapter
  research of each package type.

### Why this order

| Rule | Attack or failure it prevents |
|---|---|
| The private namespace check is first | Every later check can lead to an upstream request. A request for an internal name tells a public registry that the name exists, and the registry can answer with a package that an attacker published under that name. |
| Checks 0 to 4 come before the allow list and the exemption | An exemption is requested when a new release looks urgent, and a hijacked release looks the same. Nothing a person grants can release a version that is denied, reported as malware, or changed after it was first seen. |
| The publish time check comes before the cooldown | The cooldown needs the time. The upstream controls the metadata, so a version without a time has an unknown age and is treated as too new. |
| Missing or old feed data blocks | A mirror that cannot read the feed would serve a version that was reported an hour ago. |

## Allow list and exemption

| | Allow list entry | Exemption |
|---|---|---|
| Names | a package, or one exact version | one exact version |
| Set on | a package type, or a mirror | a mirror |
| Carries | nothing more | owner, reason, expiry time |
| Lifts | checks 7 and 8 | checks 7 and 8 |
| Never lifts | checks 0 to 4 | checks 0 to 4 |
| Ends | when the entry is removed | at the expiry time; from then on the version is decided as if the exemption did not exist |

A version without a publish time is released only by an allow list entry or an exemption. When that exemption expires,
the version is blocked again.

## Inheritance

A setting is looked up on the mirror first, then on its package type, then globally. The first level that has a value
gives the effective value. List entries are not looked up this way: the entries of all levels add up.

| Setting | Global | Package type | A mirror | Package | Direction |
|---|---|---|---|---|---|
| Cooldown | 3 days | any length | any length | no | shorter or longer; 0 turns the age checks off |
| Cooldown for OCI and Linux distribution packages | none | no setting | no setting | no | fixed by decision 0005 |
| Dry run | off | on or off | on or off | no | either way |
| Deny entry | no | yes | yes | the entry names the package or version | adds only: a mirror cannot remove an entry of its package type |
| Allow entry | no | yes | yes | the entry names the package or version | adds only, and a deny entry on any level wins |
| Exemption | no | no | yes | one exact version | applies to that mirror only |
| Private namespace | no | yes | no | name or name prefix | adds only; holds for every mirror of the package type |
| Maximum feed age | yes | no | no | no | value in `docs/concepts/03-security-defaults.md` |
| Checks 0 to 4, the order of checks, the publish time check while the cooldown is above 0 | fixed | fixed | fixed | fixed | no setting on any level |

Lists and private namespaces have no global level, because a name belongs to one package type. A change that makes a
policy looser (a shorter cooldown, dry run on, an allow entry, an exemption) is written to the audit log like every
other change. `docs/concepts/03-security-defaults.md` holds the default values and
`docs/concepts/05-roles-and-auth.md` says who may change them.

## Dry run

Dry run changes the result of checks 7 and 8 and nothing else. It exists to show what a new cooldown would block
before builds fail.

| Check | Dry run off | Dry run on |
|---|---|---|
| 0 to 4 | block | block, with the same reason code |
| 5 and 6 | serve | serve, with the same reason code |
| 7 | block `publish-time-missing` | serve `dry-run`; the audit log records `publish-time-missing` |
| 8, age below the cooldown | block `cooldown-active` | serve `dry-run`; the audit log records `cooldown-active` |
| 8, age at or above the cooldown | serve `ok` | serve `ok` |

A mirror in dry run never serves a version or file that is in a private namespace, on the deny list, in the malware
feed, without a hash in the upstream metadata, or in conflict with its hash record, and it serves nothing while the
feed data or the policy is unavailable. The deny list stays a block because an admin uses it to stop one known package
during an incident.

## What the client sees

| Request | A blocked version |
|---|---|
| Version list | is left out. A pointer to the newest version, such as `latest`, moves to the newest version that is served. The client resolves to an older version and the build does not fail. |
| The version or one of its files, asked for directly | gets an error with the reason code and a message |
| Any request under a name in a private namespace | gets the error `private-namespace` |
| A version that dry run serves | stays in the list and is served |

The message says what happened, why, and what to do ([style](../contribute/style.md#error-messages-and-screen-text)):

```text
blocked npm package next 16.5.2 (cooldown-active): it was published 2 days ago and the cooldown is 3 days.
Retry after 2026-12-18T18:55:01Z, or ask an admin for an exemption.
```

Where a blocked version disappears, per package type:

| Package type | In the version list | Source |
|---|---|---|
| Go modules | the line is removed from `$module/@v/list`; `$module/@latest` answers with the newest served version | [Go modules reference](https://go.dev/ref/mod#goproxy-protocol) |
| PyPI | the file entries are removed from the project page, in the HTML and the JSON form | [Simple repository API](https://packaging.python.org/en/latest/specifications/simple-repository-api/) |
| npm | the version is removed from `versions` and `time`; a `dist-tags` entry that points to it moves to a served version | [package metadata](https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md) |
| Cargo | the line of the version is removed from the index file of the crate | [registry index](https://doc.rust-lang.org/cargo/reference/registry-index.html) |
| Maven | the version is removed from `maven-metadata.xml`, and the checksum files of that file are computed again | [repository metadata](https://maven.apache.org/repositories/metadata.html) |
| NuGet | the leaf of the version is removed from the registration index and its pages | [package metadata resource](https://learn.microsoft.com/en-us/nuget/api/registration-base-url-resource) |
| OCI | decided in the adapter research: a client asks for a manifest by tag or digest, and a tag list exists | [distribution specification](https://github.com/opencontainers/distribution-spec/blob/main/spec.md) |
| Linux distribution packages | not possible: the signed metadata is passed through unchanged, so the version stays listed and only the file request fails | [decision 0005](../decisions/0005-default-cooldown.md); for APT the [repository format](https://wiki.debian.org/DebianRepository/Format) |

Fixed for every package type:

- A block is never answered with the status that the client reads as "not here, try another source". The `go` command
  moves on to the next entry of a comma-separated `GOPROXY` list after 404 or 410
  ([Go modules reference](https://go.dev/ref/mod#goproxy-protocol)), and the next entry can be a public proxy.
- The message contains no secret and no text of an upstream response.

Decided in the adapter research of each package type: the status code, the format of the error body, whether the
client prints the message, the exact documents and fields that are rewritten, and the answer when every version of a
package is blocked.

## Reason codes

The codes are stable. The audit log, the web UI, the client error, and the admin API (`docs/concepts/08-api.md`) use
the same code for the same decision.

| Code | Decision | Check | The decision changes when |
|---|---|---|---|
| `ok` | serve | 4 or 8 | a check gives another result |
| `allow-list` | serve | 5 | the entry is removed |
| `exemption` | serve | 6 | the exemption expires or is removed |
| `dry-run` | serve | 7, 8 | dry run is turned off; the audit entry also carries the code of the block that did not apply |
| `policy-unavailable` | block | 0 | the policy can be read again |
| `private-namespace` | block | 1 | the namespace is removed from the package type |
| `deny-list` | block | 2 | the entry is removed |
| `malware` | block | 3 | the feed withdraws the entry |
| `feed-unavailable` | block | 3 | the feed is read again |
| `hash-missing` | block | 4 | the upstream states a hash |
| `hash-mismatch` | block | 4 | the upstream states and sends the recorded hash again |
| `publish-time-missing` | block | 7 | the upstream states a time, or an allow entry or exemption is added |
| `cooldown-active` | block | 8 | the age reaches the cooldown, or an allow entry or exemption is added |

## Examples

The current time in every example is 2026-12-18T12:00:00Z. Package names, versions, and publish times are the ones the
public registries stated on 2026-12-18. Mirrors, hash records, list entries, exemptions, and the missing publish time
in examples 7 and 8 are inputs of the example. The feed entry for `chalk` 5.6.1 is `MAL-2025-46969`.

| A mirror | Package type | Cooldown | Dry run |
|---|---|---|---|
| `npm-main` | npm | 3 days, from the global level | off |
| `npm-ci` | npm | 7 days, set on the mirror | off |
| `npm-trial` | npm | 3 days, from the global level | on |
| `go-main` | Go modules | 3 days, from the global level | off |
| `pypi-html` | PyPI; its upstream sends no `upload-time` | 3 days, from the global level | off |
| `oci-main` | OCI | none | off |

The package type npm has the private namespace `@acme/`, the deny entry `event-stream` 3.3.6, and the allow entry
`typescript`. Unless a row says otherwise, the feed was read at 2026-12-18T11:00:00Z, the hash matches, and no entry
or exemption names the version.

| # | Request | Inputs | Deciding check | Decision |
|---|---|---|---|---|
| 1 | `npm-main`, `next` 16.5.2 | published 2026-12-15T18:55:01Z; age 2 days 17 hours | 8 | block `cooldown-active` until 2026-12-18T18:55:01Z |
| 2 | as 1 | an exemption on `npm-main` for `next` 16.5.2 that expires 2026-12-22T00:00:00Z | 6 | serve `exemption` |
| 3 | as 1 | an exemption on `npm-main` for `next` 16.5.2 that expired 2026-12-17T00:00:00Z | 8 | block `cooldown-active` until 2026-12-18T18:55:01Z |
| 4 | `npm-main`, `vite` 8.4.4 | published 2026-12-15T11:32:38Z; age 3 days 27 minutes | 8 | serve `ok` |
| 5 | `npm-ci`, `prettier` 3.10.3 | published 2026-12-14T03:00:08Z; age 4 days 8 hours; cooldown 7 days | 8 | block `cooldown-active` until 2026-12-21T03:00:08Z |
| 6 | `npm-main`, `prettier` 3.10.3 | as 5; cooldown 3 days | 8 | serve `ok` |
| 7 | `pypi-html`, `requests` 2.34.2, file `requests-2.34.2-py3-none-any.whl` | the upstream states no `upload-time` for the file | 7 | block `publish-time-missing` |
| 8 | as 7 | an exemption on `pypi-html` for `requests` 2.34.2 that expires 2026-12-31T00:00:00Z | 6 | serve `exemption` |
| 9 | `npm-main`, `lodash` 4.18.1 | published 2026-04-01T21:01:20Z; the upstream now states a `dist.integrity` that differs from the hash record; an exemption on `npm-main` for `lodash` 4.18.1 | 4 | block `hash-mismatch`, with an alert |
| 10 | `npm-main`, `chalk` 5.6.1 | published 2025-09-08T13:13:05Z; the tarball is in the cache; the feed lists the version | 3 | block `malware`; the tarball goes to quarantine |
| 11 | `npm-main`, `@acme/billing-client`, any version | the name is in the private namespace `@acme/` | 1 | block `private-namespace`; no request to the upstream |
| 12 | `npm-main`, `event-stream` 3.3.6 | the deny entry of the package type; an exemption on `npm-main` for `event-stream` 3.3.6 | 2 | block `deny-list` |
| 13 | `npm-trial`, `next` 16.5.3 | published 2026-12-17T05:48:56Z; age 1 day 6 hours; dry run on | 8 | serve `dry-run`; the audit log records `cooldown-active` |
| 14 | `npm-trial`, `chalk` 5.6.1 | the feed lists the version; dry run on | 3 | block `malware` |
| 15 | `npm-main`, `typescript` 7.1.2 | published 2026-12-17T21:07:07Z; age 14 hours; the allow entry `typescript` | 5 | serve `allow-list` |
| 16 | `go-main`, `golang.org/x/crypto` v0.62.0 | `Time` in `.info` is 2026-12-15T17:53:12Z; age 2 days 18 hours | 8 | block `cooldown-active` until 2026-12-18T17:53:12Z |
| 17 | `oci-main`, `pause` tag `3.10` | no publish time; OCI has no cooldown | 4 | serve `ok` |
| 18 | `npm-main`, `express` 5.3.0 | published 2026-10-09T12:56:54Z; the feed has not been read since the first start | 3 | block `feed-unavailable` |

Every blocked version in the table is left out of the version list, and a direct request gets the error with the reason
code. In example 11 every request under the name gets the error. Every served version is listed.

## Open decisions

| Decision | Options and trade-offs | Recommendation |
|---|---|---|
| A private namespace served from an internal upstream | (a) Never: check 1 blocks on every mirror, as written above. Internal packages then do not come through mirror. (b) A private namespace names one mirror that may serve it; every other mirror blocks. This changes the term "private namespace" and adds one field. | (b), because with (a) an internal upstream and the protection of its names cannot be used together. |
| Replacing a hash record after a change that was confirmed as legitimate | (a) No way: the version stays blocked while the upstream differs, and users move to another version. (b) A command on the host that needs a reason and writes to the audit log. It is one more path an attacker can talk an admin into. Neither option adds an override to the web UI. | (a) for the first version, because the hash record is the only control against a file that is swapped after publication, and every way to replace a record weakens it. |
| A local override for a feed entry that is wrong | (a) None: the block ends when the feed withdraws the entry. (b) An override for one exact version with owner, reason, and expiry. A wrong click then serves reported malware. | (a), because the feed is the one control against a package that is malicious from its first version. |
| An end time for dry run | (a) Dry run stays on until an admin turns it off. A forgotten dry run is a mirror without a cooldown. (b) Dry run needs an end time, and blocking starts when it passes. | (b), because the failure is silent. |
