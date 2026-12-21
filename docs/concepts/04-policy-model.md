# Policy model

How mirror decides whether a version is served. This is the planned design; the binary only prints its version today.
The terms are defined in `docs/concepts/01-overview.md`.

## Order of checks

mirror walks checks 0 to 9 for one version of one package on one mirror. The first check that gives a result ends the
walk. Every decision is serve or block and has exactly one [reason code](#reason-codes).

| # | Check | Input | Result | Lifted by |
|---|---|---|---|---|
| 0 | Confirmation and policy | the confirmation this node holds and its age; the stored policy of the mirror | the node holds no confirmation that is fresh: the request gets the error `no-quorum`. The policy cannot be read, or a later check cannot finish: block `policy-unavailable` | nothing |
| 1 | Private namespace | package name; the private namespaces of the package type (`types.<type>.private_namespaces`); the mirror named for the namespace, if any | the name matches and this mirror is not the one named for the namespace: block `private-namespace`, and mirror sends no request to the upstream. On the named mirror the check passes | nothing |
| 2 | Deny list | package name, version; the deny entries (`policy.deny`) of the package type and of the mirror | an entry matches: block `deny-list` | nothing |
| 3 | Malware feed | package name, version; the feed entries; the time of the last feed read | the version is listed: block `malware`, and its cached files go to quarantine. A release of this exact version that is in force on the mirror makes the check pass. Not listed, and the feed data is missing or older than the maximum feed age (`feed.max_age`): block `feed-unavailable` | a release of the exact version |
| 4 | Hash | the hash in the upstream metadata, for a Go module its verified record in the checksum database; the hash record | the upstream states no hash: block `hash-missing`. A hash record exists and differs: block `hash-mismatch` and raise an alert | nothing |
| 5 | Install scripts and external sources | the install script flag in the npm metadata; the setting `policy.install_scripts`; the dependencies in the npm or Cargo metadata; the setting `policy.external_sources` | the setting is `"block"` and the version is flagged: block `install-script`. With `"flag"`, the default, the check passes and both web UIs mark the version. A dependency comes from outside the registry and `policy.external_sources` is `"block"`, the default: block `external-source` | nothing |
| 6 | Allow list | package name, version; the allow entries (`policy.allow`) of the package type and of the mirror | an entry matches: serve `allow-list` | |
| 7 | Exemption | package name, version; the exemptions (`[[exemptions]]`) of the mirror; the current time | an exemption that has not expired matches: serve `exemption` | |
| 8 | Publish time | the stored publish time; without one, the publish time in the upstream metadata | there is none: block `publish-time-missing` | allow entry, exemption, dry run |
| 9 | Cooldown | publish time; the effective cooldown (`policy.cooldown`); the current time | the age is below the cooldown: block `cooldown-active`. Otherwise: serve `ok` | allow entry, exemption, dry run |

- A node decides a package request only while it holds a confirmation that is at most 5 seconds old by default
  ([decision 0037](../decisions/0037-a-node-serves-only-with-a-fresh-confirmation.md)). Without one it
  decides nothing: every package request, also for a version list, gets the error `no-quorum`. A single node confirms
  itself, so the check always passes there. The cluster is defined in
  [cluster mode](10-cluster-mode.md#the-serving-rule).
- A private namespace is blocked on every mirror by default. `policy.serve_private_namespaces` on one mirror names
  the namespaces that this mirror serves from an internal upstream, and every other mirror of the package type keeps
  blocking them ([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)). On the named mirror,
  checks 2 to 9 run as for any other package.
- A user with the scope `packages.release` (`docs/concepts/05-roles-and-auth.md`) can release one exact version that
  the feed lists, on one mirror, with an owner, a reason, and an expiry time: a `[[malware_releases]]` entry. It
  counts only while `policy.allow_malware_release` is on, and that key is off by default (decision 0029). A release
  never names a package, a name prefix, or a version range, and each release raises an alert. It makes check 3 pass
  and lifts nothing else: the deny list is checked before it, and the hash check, the blocks of check 5, and the age
  checks run after it. A serve decision for a released version carries `malware-release` in place of the code
  it would have had.
- A release made through the admin API names the feed reports that listed the version when it was made, at most 100,
  and its expiry is at most `policy.malware_release_max_lifetime` ahead (7 days by default, decision 0077). It counts
  only while every report that lists the version is one of them: a new report ends its effect, because the person
  who released the version never saw it, and the block raises the alert `malware-release-voided`. A version that
  the feed lists for more reports than a release can name cannot be released. A release of the config file names no reports and answers any.
- A release never moves a file out of quarantine. mirror fetches the file again from the upstream, and it must match
  the hash record; when the upstream no longer has the file, the request fails with `not-found`. When the release
  ends, the fetched copy goes to quarantine. `docs/concepts/09-storage-and-cache.md` owns this rule.
- Check 5 runs for npm and Cargo; the install script flag is npm only. `docs/concepts/03-security-defaults.md` says
  what the flag covers and what it misses, and which dependencies come from outside the registry
  ([decision 0044](../decisions/0044-dependencies-outside-the-registry.md)).
- The npm package document says only that a version has a shrinkwrap file (`_hasShrinkwrap`), not what the file
  names. Such a version is blocked with `external-source` until the core reads `npm-shrinkwrap.json` from the tarball
  and checks its entries (TODO(#167)).
- Checks 6 to 9 are the age checks. They run only when the effective cooldown for the package is greater than 0.
  Linux distribution packages have no cooldown ([decision 0005](../decisions/0005-default-cooldown.md)), so their
  walk ends after check 4 with serve `ok`. OCI images have no publish time either: their walk also ends after
  check 4, and the cooldown holds back a moved tag instead
  ([decision 0081](../decisions/0081-oci-tag-moves-wait-for-the-cooldown.md), [OCI images](14-oci-images.md)).
- The age is the current time minus the publish time, on the clock of the node that answers, in UTC, counted in
  seconds. One day is
  24 hours. A version is served from the second its age equals the cooldown. A publish time in the future gives a
  negative age and is blocked the same way.
- The decision is computed for every request from the current inputs, so a changed entry or setting applies to the
  next request. It is made for a version list and again for a file request, because a client with a lockfile asks for
  the file without asking for the list.
- Nothing that decides a request is kept without the applied index it was built from
  (`docs/concepts/06-architecture.md`). A prepared policy or a filtered version list is built again when the index
  moved. An expiry time is compared with the current time when it is read; no timer changes a decision.
- Check 4 compares hashes whenever the upstream metadata is read. Before a file is served, its bytes are compared with
  the hash in the upstream metadata and with the hash record. Bytes that match the upstream metadata and differ from
  the hash record are a `hash-mismatch`. Bytes that differ from the upstream metadata are the error
  `download-mismatch` ([errors that are not decisions](#errors-that-are-not-decisions)).
- Check 4 reads every file of the version. `hash-missing` blocks the file that has no hash. `hash-mismatch` blocks
  every file of the version for as long as the upstream states or sends a hash that differs from the hash record.
- A hash record is never replaced: no response of an upstream, no setting, no command, and no web UI does it
  (decision 0029). A version whose hash changed for a legitimate reason stays blocked, and users take another version.
- For a public Go module, the upstream hash is its `h1:` record in the checksum database. mirror uses a record only
  after the signed tree head and the inclusion and consistency proofs check out; without such a record the file has
  no upstream hash ([decision 0042](../decisions/0042-go-checksum-database.md)).
- A Go module under a private namespace, or from an upstream with credentials, is never looked up in the checksum
  database. Its first download is trusted: its `h1:` hash becomes the hash record, and the audit log records the time
  and the user or token of the request. Every later download is compared with that record like any other.
- The first publish time mirror sees for a version, or for a file where the package type gives a time per file, is
  stored with the hash record and is the input of checks 8 and 9 from then on. A later, different time from the
  upstream changes nothing; it is written to the audit log and raises the alert `publish-time-changed`
  ([decision 0043](../decisions/0043-publish-time-pinned-at-first-sight.md)).
- An OCI tag that points to another digest than the recorded one raises an alert, and the tag keeps its recorded
  digest until the new one has been seen for the cooldown
  ([decision 0081](../decisions/0081-oci-tag-moves-wait-for-the-cooldown.md)).
- Where a package type gives the publish time per file, as PyPI does with `upload-time`, checks 8 and 9 decide per
  file. A file added later to an old version starts its own cooldown, and the older files stay served.

### Why this order

| Rule | Attack or failure it prevents |
|---|---|
| The private namespace check is first | Every later check can lead to an upstream request. A request for an internal name tells a public registry that the name exists, and the registry can answer with a package that an attacker published under that name. |
| Checks 0 to 5 come before the allow list and the exemption | An exemption is requested when a new release looks urgent, and a hijacked release looks the same. An allow entry or an exemption cannot let through a version that is denied, reported as malware, changed after it was first seen, or stopped by a rule the admin set for the whole mirror. A reported version comes through only by its own release, which raises an alert. |
| The publish time check comes before the cooldown | The cooldown needs the time. The upstream controls the metadata, so a version without a time has an unknown age and is treated as too new. |
| Missing or old feed data blocks | A mirror that cannot read the feed would serve a version that was reported an hour ago. |

## Entries and exemptions

| | Deny entry | Allow entry | Exemption | Release of a reported version |
|---|---|---|---|---|
| Names | a package, a name prefix, or one exact version | a package, or one exact version | one exact version | one exact version, never a package |
| Key | `policy.deny` | `policy.allow` | `[[exemptions]]` | `[[malware_releases]]`, while `policy.allow_malware_release` is on |
| Set on | a package type, or a mirror | a package type, or a mirror | a mirror | a mirror |
| Fields | package, optional version, reason | package, optional version, reason | package, version, owner, reason, expiry time | package, version, owner, reason, expiry time |
| Effect | blocks in check 2 | lifts checks 8 and 9 | lifts checks 8 and 9 | makes check 3 pass |
| Never lifts | | checks 0 to 5 | checks 0 to 5 | every other check |
| Ends | when the entry is removed | when the entry is removed | at the expiry time; from then on the version is decided as if the exemption did not exist | at the expiry time; from then on the version is blocked as `malware` again |

- The reason is required. It goes into the audit log and, for a deny entry, into the block message.
- An allow entry for a package also lets a later, hijacked release of that package through the cooldown
  ([decision 0017](../decisions/0017-operators-set-their-policy.md)). The deny list, the malware feed, the hash check,
  and the install script block still apply to it.
- A name prefix is written with a trailing `*`, in a deny entry and in a private namespace. There are no version
  ranges. How names are normalized and where a prefix may end is decided in the adapter research of each package type.
- The policy refuses a name that the client of the package type never sends, with the rules its adapter applies to a
  request: a Go module path of ASCII letters, digits, `-`, `.`, `_`, `~`, and `/` that starts with a domain name and
  is written decoded, without the `!` of the proxy protocol; an npm name of the characters that `encodeURIComponent`
  leaves as they are, with an optional `@scope/`; a PyPI name in the syntax of PEP 508, with a letter or a digit first
  and last; the crate, Maven, and NuGet rules of their adapters. A name outside ASCII is refused on every type. A file
  with such an entry stops the start and a reload; an entry of the admin API gets `invalid-request`.
- A version is compared in the form its package type compares it. For PyPI that is the key of PEP 440: `1.0`,
  `1.0.0`, and `v1.0` are one version, and `1.0RC1` is `1.0rc1`. npm takes a SemVer 2.0.0 version without a leading
  `v` or `=` and ignores build metadata: `1.2.3+build` is `1.2.3`. Go modules take the canonical version with the
  leading `v`, such as `v1.2.3`. The policy refuses an entry, an exemption, or a release whose version the package
  type cannot read: an entry in a spelling the client never sends fails to load instead of blocking nothing.
- A deny entry for a version without a `+` also blocks every variant of it with a `+`: the local versions of PyPI
  (`1.0` blocks `1.0+ubuntu.1`) and `+incompatible` of Go (`v2.0.0` blocks `v2.0.0+incompatible`). Blocking more
  is the safe side. An allow entry, an exemption, and a release name only the exact version.
- Maven resolves a version by the string in its repository path, so `1.0`, `1.0.0`, and `1-ga` are separate
  versions with their own files, although Maven orders them alike. A deny entry matches every spelling with the same
  canonical form of Maven's version order, which also joins a few versions Maven orders apart, such as `2-2` and
  `2ga2`: blocking more is the safe side. An allow entry, an exemption, and a release name the version exactly as
  written.
- A version without a publish time is released only by an allow entry or an exemption. When that exemption expires,
  the version is blocked again. One blocked pull of a file of such a version records that the upstream lists it,
  and from then on it can be asked for (below).
- An admin adds and removes deny and allow entries in the database through the admin API. They add to the entries
  of the config file and are in force from the next request: every change counts up a number in the database in the
  same transaction, and a node builds the policy of a mirror again only when that number moved. A list holds at most
  10000 entries of the database on one package type and 10000 on one mirror; one more gets `too-many-entries`.
- An entry on a mirror keeps the package type the mirror had when the entry was added. A start or a reload in which
  that mirror has another type is refused and names the entries to remove first: a deny entry is never dropped
  without a word, and an allow entry is never read by the rules of another type. The entries of a mirror that the
  config no longer holds stay in the database and decide nothing; they are in force again when a mirror of the same
  name and type comes back. An entry of the database that the policy cannot take, such as one another node wrote
  with older rules, blocks every version of its mirror with `policy-unavailable`, the log names its id, and it can
  still be removed through the API.
- By default a request for an exemption is approved by another user than the one who made it. A request made with
  a machine token is also the own request of each user who created or rotated that token. With
  `policy.approve_own_request` on, a security admin or an admin can approve an own request, and each such approval
  raises an alert (decision 0029, `docs/concepts/05-roles-and-auth.md`).
- A request or a grant is taken only for a version that mirror holds a record of: a publish time of the version or
  of one of its files, a hash record, or a sight, compared in the normal form of the package type. A sight is
  written when a pull of a file is decided from upstream metadata that lists the version, whatever the decision:
  the package type, the name in its normal form, the version as its exact key, and the time, nothing from the
  request. It is written once and kept, and a package holds at most 100000. Any other version gets
  `version-not-seen`: pull it once, the pull is blocked and records the version, then ask. mirror asks no upstream
  for a request, so without a record it cannot tell what the exemption would lift, and a version the upstream never
  listed stays without one.
- A request is taken only for a version that is blocked now with `cooldown-active` or `publish-time-missing`; any
  other block gets `not-exemptable`. mirror decides that from what it stored, with the entries and exemptions of the
  database; for a version with a publish time for each file, the latest one counts. A request lets nothing through.
  One still open at the end of the cooldown is closed, and its user may ask again.
- An expiry is at most `policy.exemption_max_lifetime` (30 days by default) after the approval, and for a version
  blocked with `cooldown-active` not after the end of its cooldown, when the exemption would lift nothing
  ([decision 0071](../decisions/0071-exemption-max-lifetime.md)). A later expiry is refused, not shortened.
- An exemption of the database names the package type of its mirror. When the mirror now has another type, the
  exemption decides nothing until a mirror of that name and type comes back.

## Inheritance

A setting is looked up on the package first, then on the mirror, then on its package type, then globally. The first
level that has a value gives the effective value. Entries are not looked up this way: the entries of all levels add up.

| Setting | Global | Package type | A mirror | Package | Direction |
|---|---|---|---|---|---|
| Cooldown (`policy.cooldown`) | 3 days | any length | any length | any length | shorter or longer on every level; 0 turns the age checks off |
| Cooldown for Linux distribution packages | none | no setting | no setting | no | fixed by decision 0005 |
| Cooldown for OCI | 3 days for a moved tag | any length | any length | any length | as `policy.cooldown`; it delays a moved tag, never a digest (decision 0081) |
| Dry run (`policy.dry_run`, `policy.dry_run_until`) | off | on or off | on or off | never | either way; turned on with an end time, or without an end with a reason |
| Install scripts (`policy.install_scripts`) | no | npm: flag or block | npm: flag or block | no | stricter only: a mirror cannot go back to flag when its package type blocks |
| External sources (`policy.external_sources`) | no | no | npm and Cargo: block or allow | no | block by default; allow needs a reason and an owner (decision 0044) |
| Deny entry (`policy.deny`) | no | yes | yes | the entry names it | adds only: a mirror cannot remove an entry of its package type |
| Allow entry (`policy.allow`) | no | yes | yes | the entry names it | adds only, and a deny entry on any level wins |
| Exemption (`[[exemptions]]`) | no | no | yes | one exact version | applies to that mirror only |
| Private namespace (`types.<type>.private_namespaces`) | no | yes | one mirror can serve it (`policy.serve_private_namespaces`) | name or name prefix | adds only; holds for every mirror of the package type except the named one |
| Release of a reported version (`[[malware_releases]]`) | `policy.allow_malware_release`, off | no | a release belongs to one mirror | one exact version | never a whole package |
| Maximum feed age (`feed.max_age`) | yes | no | no | no | value in `docs/concepts/03-security-defaults.md` |
| Confirmation age | 5 seconds | no | no | no | one value for the whole cluster, from 4 times the election timeout plus 1 second up to 30 seconds (decisions 0037 and 0058) |
| Check 0, the hash check, the order of checks, the publish time check while the cooldown is above 0 | fixed | fixed | fixed | fixed | no setting on any level |

Entries and private namespaces have no global level, because a name belongs to one package type. A change that makes
a policy looser (a shorter cooldown, dry run on, an allow entry, an exemption, a release of a reported version, a
mirror named for a private namespace, external sources allowed) needs a reason and is written to the audit log
([decision 0017](../decisions/0017-operators-set-their-policy.md), decision 0029).
`docs/concepts/03-security-defaults.md` holds the default values and `docs/concepts/05-roles-and-auth.md` says who may
change them.

## Dry run

Dry run changes the result of checks 8 and 9 and nothing else. It exists to show what a new cooldown would block
before builds fail. Dry run (`policy.dry_run`) is turned on with an end time in `policy.dry_run_until`, and from
that time the mirror blocks as with dry run off: a forgotten dry run would be a mirror without a cooldown. An admin
can set a dry run without an end, with the value `"never"` and a reason (decision 0029).

| Check | Dry run off | Dry run on |
|---|---|---|
| 0 to 5 | block | block, with the same reason code |
| 6 and 7 | serve | serve, with the same reason code |
| 8 | block `publish-time-missing` | serve `dry-run`; the audit log records `publish-time-missing` |
| 9, age below the cooldown | block `cooldown-active` | serve `dry-run`; the audit log records `cooldown-active` |
| 9, age at or above the cooldown | serve `ok` | serve `ok` |

A mirror in dry run never serves a version or file that is blocked by the private namespace check, on the deny list,
in the malware feed without a release, without a hash in the upstream metadata, in conflict with its hash record, or
stopped by check 5, and it serves nothing while the feed data or the policy is unavailable or the node holds no fresh
confirmation. The deny list stays a block because an admin uses it to stop one known package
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

When the public address of the user port (`user.public_url`) is set, the message ends with a link to the page of
that version on the user web UI ([decision 0015](../decisions/0015-three-ports.md)). Without that setting the message
has no link. A developer sees the block and asks for an exemption on the user port; approving it is on the admin
port.

Where a blocked version disappears, per package type:

| Package type | In the version list | Source |
|---|---|---|
| Go modules | the line is removed from `$module/@v/list`; `$module/@latest` answers with the newest served version | [Go modules reference](https://go.dev/ref/mod#goproxy-protocol) |
| PyPI | the file entries are removed from the project page, in the HTML and the JSON form | [Simple repository API](https://packaging.python.org/en/latest/specifications/simple-repository-api/) |
| npm | the version is removed from `versions` and `time`; a `dist-tags` entry that points to it moves to a served version | [package metadata](https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md) |
| Cargo | the line of the version is removed from the index file of the crate | [registry index](https://doc.rust-lang.org/cargo/reference/registry-index.html) |
| Maven | the version is removed from `maven-metadata.xml`, and the checksum files of that file are computed again | [repository metadata](https://maven.apache.org/repositories/metadata.html) |
| NuGet | the leaf of the version is removed from the registration index and its pages | [package metadata resource](https://learn.microsoft.com/en-us/nuget/api/registration-base-url-resource) |
| OCI | a version is a tag: a held tag answers with its recorded digest, and a blocked tag or digest answers with the block; the tag list is passed through ([OCI images](14-oci-images.md)) | [distribution specification](https://github.com/opencontainers/distribution-spec/blob/main/spec.md) |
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

The codes are stable. The audit log, both web UIs, the client error, the user API, and the admin API
(`docs/concepts/08-api.md`) use the same code for the same decision.

| Code | Decision | Check | The decision changes when |
|---|---|---|---|
| `ok` | serve | 4, 5, or 9 | a check gives another result |
| `allow-list` | serve | 6 | the entry is removed |
| `exemption` | serve | 7 | the exemption expires or is removed |
| `malware-release` | serve | 3, then every later check | the release expires or is removed, `policy.allow_malware_release` is turned off, a new feed report lists the version, or a later check blocks |
| `dry-run` | serve | 8, 9 | dry run is turned off or its end time passes; the audit entry also carries the code of the block that did not apply |
| `no-quorum` | no decision: every package request gets the error | 0 | the node holds a fresh confirmation again |
| `policy-unavailable` | block | 0 | the policy can be read again |
| `private-namespace` | block | 1 | the namespace is removed from the package type, or this mirror is named for it |
| `deny-list` | block | 2 | the entry is removed |
| `malware` | block | 3 | the feed withdraws the entry, or a release of the exact version is in force |
| `feed-unavailable` | block | 3 | the feed is read again |
| `hash-missing` | block | 4 | the upstream states a hash |
| `hash-mismatch` | block | 4 | the upstream states and sends the recorded hash again |
| `install-script` | block | 5 | the setting is `"flag"` again, or the metadata no longer flags the version |
| `external-source` | block | 5 | the mirror allows external sources, or the metadata no longer names a dependency from outside the registry |
| `publish-time-missing` | block | 8 | the upstream states a time, or an allow entry or exemption is added |
| `cooldown-active` | block | 9 | the age reaches the cooldown, or an allow entry or exemption is added |

### Errors that are not decisions

A request can fail for a reason other than the policy. These codes are as stable as the reason codes. No entry, no
exemption, and no dry run changes them.

| Code | When | Defined in |
|---|---|---|
| `not-found` | the path is not one the protocol of the package type knows, or the upstream does not have the package, the version, or the file | `docs/concepts/06-architecture.md` |
| `upstream-unavailable` | the upstream cannot be reached or does not answer in time, and the cache cannot answer | `docs/concepts/06-architecture.md` |
| `size-limit` | a response or a file is larger than its size limit | `docs/concepts/09-storage-and-cache.md` |
| `download-mismatch` | the downloaded bytes differ from the hash in the upstream metadata; the bytes are discarded | `docs/concepts/09-storage-and-cache.md` |
| `download-invalid` | the downloaded file is not a valid archive of its package type; the bytes are discarded | `docs/concepts/09-storage-and-cache.md` |
| `format-unsupported` | the upstream sends an index in a format that mirror cannot read or check, such as a package list of an RPM repository compressed with zstd or xz; no package that the index would name is served | [decision 0082](../decisions/0082-rpm-repositories.md) |
| `blob-damaged` | the bytes of a stored file no longer match its hash; the file goes to quarantine, and mirror fetches it again | `docs/concepts/09-storage-and-cache.md` |
| `quarantined` | the decision is serve, and the stored file is in quarantine | `docs/concepts/09-storage-and-cache.md` |
| `storage-full` | the file cannot be written because the disk is full | `docs/concepts/09-storage-and-cache.md` |
| `audit-unavailable` | the audit log entry cannot be written; nothing is sent | `docs/concepts/09-storage-and-cache.md` |
| `file-host-refused` | the decision is serve, and the metadata names the file on a host that is not the host of the upstream, not a file host the package type declares for that public upstream, and not in `mirrors.<name>.upstream_file_hosts`; mirror does not fetch the file, and the version list leaves it out | [decision 0045](../decisions/0045-file-hosts-of-an-upstream.md) |
| `auth-unavailable` | the pull token cannot be checked because the database cannot be read; the request is refused, never let through | `docs/concepts/05-roles-and-auth.md` |

`not-found` is the only code that may be answered with the status a client reads as "not here". A request without a
valid pull token never reaches these codes: the repository port answers it with `401` and the problem type
`unauthenticated` (`docs/concepts/05-roles-and-auth.md`).

## Examples

The current time in every example is 2026-12-18T12:00:00Z. Package names, versions, publish times, and install script
flags are the ones the public npm, Go, PyPI, and OCI registries stated on 2026-12-18. Mirrors, hash records, entries,
exemptions, the release, the internal package of example 22, and the missing publish time in examples 7 and 8 are
inputs of the example. The feed entry for `chalk`
5.6.1 is `MAL-2025-46969`.

| A mirror | Package type | Cooldown | Other settings |
|---|---|---|---|
| `npm-main` | npm | 3 days, from the global level | |
| `npm-ci` | npm | 7 days, set on the mirror | `policy.install_scripts = "block"` |
| `npm-trial` | npm | 3 days, from the global level | `policy.dry_run` on, `policy.dry_run_until` is 2026-12-31T00:00:00Z |
| `npm-internal` | npm; an internal upstream | 3 days, from the global level | `policy.serve_private_namespaces` names `@acme/*` |
| `go-main` | Go modules | 3 days, from the global level | |
| `pypi-html` | PyPI; its upstream sends no `upload-time` | 3 days, from the global level | |
| `oci-main` | OCI | 3 days for a moved tag, from the global level | |

The package type npm has the private namespace `@acme/*`, the deny entry `event-stream` 3.3.6, and the allow entry
`typescript` for the whole package. Unless a row says otherwise, the feed was read at 2026-12-18T11:00:00Z, the hash
matches, the metadata flags no install script, and no entry or exemption names the version.

| # | Request | Inputs | Deciding check | Decision |
|---|---|---|---|---|
| 1 | `npm-main`, `next` 16.5.2 | published 2026-12-15T18:55:01Z; age 2 days 17 hours | 9 | block `cooldown-active` until 2026-12-18T18:55:01Z |
| 2 | as 1 | an exemption on `npm-main` for `next` 16.5.2 that expires 2026-12-22T00:00:00Z | 7 | serve `exemption` |
| 3 | as 1 | an exemption on `npm-main` for `next` 16.5.2 that expired 2026-12-17T00:00:00Z | 9 | block `cooldown-active` until 2026-12-18T18:55:01Z |
| 4 | `npm-main`, `vite` 8.4.4 | published 2026-12-15T11:32:38Z; age 3 days 27 minutes | 9 | serve `ok` |
| 5 | `npm-ci`, `prettier` 3.10.3 | published 2026-12-14T03:00:08Z; age 4 days 8 hours; cooldown 7 days | 9 | block `cooldown-active` until 2026-12-21T03:00:08Z |
| 6 | `npm-main`, `prettier` 3.10.3 | as 5; cooldown 3 days | 9 | serve `ok` |
| 7 | `pypi-html`, `requests` 2.34.2, file `requests-2.34.2-py3-none-any.whl` | the upstream states no `upload-time` for the file | 8 | block `publish-time-missing` |
| 8 | as 7 | an exemption on `pypi-html` for `requests` 2.34.2 that expires 2026-12-31T00:00:00Z | 7 | serve `exemption` |
| 9 | `npm-main`, `lodash` 4.18.1 | published 2026-04-01T21:01:20Z; the upstream now states a `dist.integrity` that differs from the hash record; an exemption on `npm-main` for `lodash` 4.18.1 | 4 | block `hash-mismatch`, with an alert |
| 10 | `npm-main`, `chalk` 5.6.1 | published 2025-09-08T13:13:05Z; the tarball is in the cache; the feed lists the version | 3 | block `malware`; the tarball goes to quarantine |
| 11 | `npm-main`, `@acme/billing-client`, any version | the name is in the private namespace `@acme/*`, and `npm-main` is not the mirror named for it | 1 | block `private-namespace`; no request to the upstream |
| 12 | `npm-main`, `event-stream` 3.3.6 | the deny entry of the package type; an exemption on `npm-main` for `event-stream` 3.3.6 | 2 | block `deny-list` |
| 13 | `npm-trial`, `next` 16.5.3 | published 2026-12-17T05:48:56Z; age 1 day 6 hours; dry run on | 9 | serve `dry-run`; the audit log records `cooldown-active` |
| 14 | `npm-trial`, `chalk` 5.6.1 | the feed lists the version; dry run on | 3 | block `malware` |
| 15 | `npm-main`, `typescript` 7.1.2 | published 2026-12-17T21:07:07Z; age 14 hours; the allow entry for the package `typescript` | 6 | serve `allow-list` |
| 16 | `go-main`, `golang.org/x/crypto` v0.62.0 | `Time` in `.info` is 2026-12-15T17:53:12Z; age 2 days 18 hours | 9 | block `cooldown-active` until 2026-12-18T17:53:12Z |
| 17 | `oci-main`, `pause` tag `3.10` | no publish time; the tag is seen for the first time | 4 | serve `ok` |
| 18 | `npm-main`, `express` 5.3.0 | published 2026-10-09T12:56:54Z; the feed has not been read since the first start | 3 | block `feed-unavailable` |
| 19 | `npm-main`, `chalk` 5.6.1 | as 10; an allow entry of the package type for the package `chalk` | 3 | block `malware` |
| 20 | `npm-ci`, `esbuild` 0.28.2 | published 2026-08-08T20:00:55Z; the metadata flags an install script; an exemption on `npm-ci` for `esbuild` 0.28.2 | 5 | block `install-script` |
| 21 | `npm-main`, `chalk` 5.6.1 | as 10; `policy.allow_malware_release` is on; a `[[malware_releases]]` entry on `npm-main` for `chalk` 5.6.1 that expires 2026-12-20T00:00:00Z; the upstream still has the tarball | 9 | serve `malware-release` |
| 22 | `npm-internal`, `@acme/billing-client` 2.3.0 | the name is in the private namespace `@acme/*`, and `npm-internal` is the mirror named for it; the internal upstream states the publish time 2026-11-02T09:00:00Z | 9 | serve `ok` |

Every blocked version in the table is left out of the version list, and a direct request gets the error with the reason
code. In example 11 every request under the name gets the error. Every served version is listed.

## Open decisions

None. The five questions this section held are decided: number 1 by
[decision 0017](../decisions/0017-operators-set-their-policy.md) and numbers 2 to 5 by
[decision 0029](../decisions/0029-settings-that-open-a-strict-default.md). The rules are in the sections above.
