# Storage and cache

How mirror stores files on disk, which limits an admin sets, and which safety rules no setting turns off. This is the
planned design; the binary only prints its version today. The terms are those of `docs/concepts/01-overview.md`.

## Settings

The column "Levels" says where a value can be set; the narrower level wins. A changed cache setting takes effect
without a restart, by a reload or a change in the admin web UI (`docs/concepts/07-configuration.md`). A value outside
the allowed range stops the start, and a reload with such a value changes nothing; the error names the setting and
the value, and `mirror config check` reports the same. The syntax, the units, and the final spelling of the names are
in `docs/concepts/07-configuration.md` and `docs/use/config-reference.md`. How a default that protects is changed is
in `docs/concepts/03-security-defaults.md`. The error codes on this page are defined in
`docs/concepts/04-policy-model.md`, and the alerts in `docs/concepts/12-alerts-and-metrics.md`.

| Setting | What it does | Levels | Default | Allowed values | At the limit |
|---|---|---|---|---|---|
| `cache.mode` | `on` stores blobs and evicts by the limits, `off` stores nothing, `keep` stores and never evicts | global, mirror | `on` | `on`, `off`, `keep` | see [cache modes](#cache-modes) |
| `cache.max_size` | upper limit for the total size of the blobs; the global value covers all mirrors, a mirror's value covers its own blobs | global, mirror | 50 GB | at least the largest `cache.max_artifact_size` in effect; a value above the volume size has no effect, because `cache.min_free_disk` acts first | [eviction](#eviction); if nothing can be evicted, [pass-through](#when-the-limits-cannot-be-met) |
| `cache.max_unused` | a blob that was not served for this long is evicted | global, mirror | 90 days | 1 day or longer | the next cleanup run evicts the blob; its hash record stays |
| `cache.min_free_disk` | share of the volume of the storage folder that stays free | global | 10% | 1% to 90% | eviction; if nothing can be evicted, pass-through |
| `cache.max_artifact_size` | largest file that mirror fetches | global, package type, mirror | [per package type](#defaults-per-package-type) | 1 MB up to `cache.max_size` | the download stops at the limit, the temp file is removed, and the request fails with `size-limit` |
| `cache.metadata_ttl` | how long fetched metadata is reused before it is fetched again | global, package type, mirror | per package type | 0 (fetch on every request) to 24 hours | the next request fetches the metadata again |
| `cache.stale_if_down` | serve metadata past its lifetime while the upstream is down, for at most the set time | global, mirror | off | off, or 1 minute to 7 days | after the set time the request fails with `upstream-unavailable` |
| `cache.scrub_interval` | time in which the [scrub](#scrub) reads every blob once | global | 7 days | 1 to 30 days, never off | a pass that takes longer raises an alert and continues |
| `cache.scrub_rate` | most bytes per second the scrub reads | global | 32 MB per second | 1 MB per second or more | the scrub waits |

### Defaults per package type

mirror uses its own lifetime for metadata and ignores the cache headers of an upstream: a hostile upstream could send
a long lifetime to keep an old version list alive. The table has the built-in value of each package type; no global
value is set by default. The lifetime defaults are the `max-age` value that the public
registry sent with its version list on 2026-12-18, where it sent one. "Starting value" marks a number with no source.

| Package type | `cache.max_artifact_size` | Reason for the size | `cache.metadata_ttl` | Reason for the lifetime |
|---|---|---|---|---|
| Go modules | 500 MiB | the `go` command accepts no larger module zip ([Go modules reference](https://go.dev/ref/mod#zip-path-size-constraints)) | 1 minute | `proxy.golang.org` sends 60 seconds |
| PyPI | 1 GB | PyPI limits a file to 100 MB and raises the limit for single projects on request ([PyPI docs](https://docs.pypi.org/project-management/storage-limits/)) | 10 minutes | `pypi.org` sends 600 seconds |
| npm | 500 MB | starting value | 5 minutes | `registry.npmjs.org` sends 300 seconds |
| Cargo | 100 MB | crates.io limits a `.crate` file to 10 MB ([Cargo book](https://doc.rust-lang.org/cargo/reference/publishing.html)); the rest is room for other registries | 10 minutes | `index.crates.io` sends 600 seconds |
| Maven | 1 GB | Maven Central accepts an upload of at most 1 GB ([Central docs](https://central.sonatype.org/publish/publish-portal-upload/)) | 10 minutes | starting value |
| NuGet | 300 MB | nuget.org limits a package to about 250 MB ([NuGet docs](https://learn.microsoft.com/en-us/nuget/nuget-org/publish-a-package#package-size-limits)) | 5 minutes | starting value |
| OCI | 10 GB | starting value | 5 minutes | starting value |
| Linux distribution packages | 2 GB | starting value | 2 minutes | `deb.debian.org` sends 120 seconds for `InRelease` |

### Cache modes

| | `on` | `off` | `keep` |
|---|---|---|---|
| Blobs are stored | yes | no | yes |
| Eviction | by size, time unused, and free disk | the next cleanup run ends every use of the mirror | never; at a limit mirror stops storing ([pass-through](#when-the-limits-cannot-be-met)) |
| Metadata is reused | for its lifetime | no, it is fetched on every request | for its lifetime |
| Hash verified before every serve; hash records, audit log, and quarantine | yes | yes | yes |

In `off`, a file is handled as in [pass-through](#when-the-limits-cannot-be-met), so the mirror needs free disk of up
to `cache.max_artifact_size` for each download in progress. A pin is refused for a mirror in `off`, and a change to
`off` is refused while the mirror has pins; the error names the pins.

## Terms added here

| Term | Meaning |
|---|---|
| use | A mirror uses a blob once it fetched and verified that file from its own upstream. The database records each use and when the mirror last served the blob. Eviction ends a use; the file is deleted when no mirror uses it. |
| cleanup run | The job that evicts blobs. It runs at the start of the node, every hour, and before a store that would break a limit. |
| pass-through | A file is fetched, verified, served, and not stored. |
| scrub | The background job that reads every stored file and compares its hash. |

## Storage folder

The built-in layout. `storage.dir` is the storage folder; the database and its key file are outside it. The audit log
is a table in the database ([decision 0027](../decisions/0027-audit-log-in-the-database.md)). The backups that mirror
writes before a database migration and on a schedule are next to the database, also outside the storage folder
([operation on the host](11-host-operation.md#backups)). They are encrypted with
the key of the database, and no cleanup run touches them
([decision 0030](../decisions/0030-migrations-at-start-after-a-backup.md)).

```text
mirror-data/
  storage/                 storage.dir
    blobs/sha256/e3/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    tmp/<random name>
    quarantine/sha256/e3/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    blob-key-id            names the key of the encrypted blobs
  mirror.db                database.path
  database.key             database.key_file
  blob.key                 the key of the encrypted blobs
```

- `blobs/` holds one file per blob. The name is the sha256 of the content in 64 hex characters, in a folder named by
  the first two.
- `tmp/` holds downloads that are not verified yet. mirror makes the names from its own random numbers.
- `quarantine/` holds files that must never be served and are kept for analysis. Who may read or delete them is in
  `docs/concepts/05-roles-and-auth.md`.
- The storage folder holds nothing else but the version marker of its layout (decision 0030) and the key id of its
  [encrypted blobs](#encrypted-blobs). Its three folders are on one file system, so a rename between them never
  copies data.
- A metadata document is stored as a blob, byte for byte as the upstream sent it. The database holds its hash, the
  time of the fetch, and the values mirror read from it.
- One running mirror process owns a storage folder. A second process on the same folder refuses to start. A single
  node is a cluster of one, and each node of a cluster has its own storage folder.
- Blobs, their database entries (uses and serve times), and the progress of the scrub are node state. Hash records
  and quarantine marks are agreed state: they change only through the apply function of
  `docs/concepts/06-architecture.md`. How nodes copy files between them is in
  [cluster mode](10-cluster-mode.md#copying-often-requested-files-between-nodes).
- A lookup starts in the database, from mirror, package, version, and file to the hash. A hash that a client sends,
  such as an OCI digest, finds a blob only if the mirror of that request uses it. A blob without a database entry is
  never served.
- A blob that several mirrors use is stored once. It counts in full for the size of each mirror and once for the
  global size.
- Planned for later: a second storage backend for object storage. This document covers the local disk.

## Fixed rules

No setting, role, or exemption turns rules 1 to 10 off
([decision 0011](../decisions/0011-local-cache-and-safety-rules.md)). Rule 11 is a default with one setting.

| # | Rule | Attack or failure it prevents |
|---|---|---|
| 1 | Content-addressed names. mirror computes the path of a blob from the sha256 of the bytes it received. No part of a path comes from a package name, a version, a URL, a header, or an archive entry. | A crafted name such as `../../etc/cron.d/x` writes outside the folder. A Windows device name such as `NUL` or two names that differ only in case hit the wrong file. One file overwrites another. |
| 2 | Cage. Every file operation in the storage folder goes through one `os.Root` that is opened on the folder at start. | A bug that lets outside input into a path after all, or a symbolic link planted in the folder, reads or writes outside it. With the cage the call returns an error. |
| 3 | Write to a temp file, verify, sync, rename. A file gets its final name only after its hash matched and its bytes are on disk. | A partial download, a download with the wrong content, or a file cut off by a crash or a power loss is served as if it were complete. |
| 4 | Verify before every serve. mirror hashes the whole blob, compares the result with the name and the hash record, and sends the bytes from the same open file. | Bit rot, a failing disk, a wrong restore from a backup, or a blob changed by someone with write access reaches a client between two scrub passes. |
| 5 | Background scrub over all stored files. | Damage in a blob that nobody requests stays unseen until the day it is needed, when the upstream may be down or may no longer have the file. |
| 6 | The hash record survives eviction and is also written in `off`. A file that is fetched again must match it, or it is blocked. | An attacker who controls the upstream waits until a version is evicted, or fills the cache to force that, and then delivers other content for the same version. |
| 7 | The audit log is never evicted. It is a table in the database, outside the storage folder ([decision 0027](../decisions/0027-audit-log-in-the-database.md)). No cache limit and no cleanup run touches it, and the code has no function that changes or deletes an entry. | After an incident nobody can tell who pulled the bad version, because filling the cache pushed the records out. |
| 8 | Quarantine. A file reported as malware gets a quarantine mark, and each node moves its copy from `blobs/` to `quarantine/`. No route on the repository port or the user port reads from there, and the file stays until it is deleted through the admin port. A delete removes the quarantine mark for the cluster; each node deletes its own copy when it next sees the mark gone, and the node that answers the delete, as a single node does, deletes its copy at once; when it cannot, nothing is deleted. A release of a reported version does not move it back; see [quarantine and a released version](#quarantine-and-a-released-version). | The cached copy of a malicious version is still served after the upstream removed it. The file is gone before anyone analyzed it. |
| 9 | Folders have mode 0700 and files 0600, owned by the service user. mirror refuses to start if the storage folder has another owner or is open to group or others. [Windows](#windows) uses an ACL. | Another account on the host reads private packages or replaces a blob. |
| 10 | Archives are never extracted to disk, and upstream content is never executed ([decision 0021](../decisions/0021-archives-read-in-memory.md)). mirror reads inside an archive, or decompresses upstream data, only in memory, as a stream, in one package, with fixed limits on the number of entries, the size of one entry, the total size after decompression, and the time. No file path and no command is built from an entry name. What mirror reads inside is used for checks only; a client gets the stored file, byte for byte. No blob has an execute bit, and no blob path is passed to another program. | Not extracted, no path from an entry name: an entry named `../../x` writes outside its target folder. Not executed, no execute bit, no path to another program: code from a package runs on the host of mirror. In memory with limits: a small archive expands until the memory or the disk is full, or an archive with millions of entries stalls mirror. One package: a second reader of hostile archives that nobody audits. Checks only: a client gets bytes that mirror rebuilt and that differ from the verified file. |
| 11 | Default: only authenticated clients trigger a fetch. A download from an upstream starts only for a request with a valid token. Per mirror, an admin can allow pulls without a token with `mirrors.<name>.pull_without_token` ([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)); see [pulls without a token](#pulls-without-a-token). The repair of a blob is a fetch with no client request behind it. | Anyone who reaches the repository port fills the disk, uses up the rate limit of the upstream, or uses mirror as an open proxy. |

### What `os.Root` guarantees

`os.Root` exists since Go 1.24 ([release notes](https://go.dev/doc/go1.24#directory-limited-filesystem-access)).
`go.mod` pins Go 1.27.5, whose `os.Root` has the methods the write path needs: `OpenFile`, `Rename`, `Remove`, and
`Mkdir`. The rows are from the documentation of the type ([package os](https://pkg.go.dev/os#Root)).

| Guaranteed | Not guaranteed |
|---|---|
| A name that refers to a location outside the root returns an error. | Crossing a file system boundary or a Linux bind mount is not stopped. |
| A symbolic link is followed only if it stays inside the root. An absolute link is refused. | `/proc` special files and Unix device files inside the root can be opened. |
| On Windows, reserved device names such as `NUL` and `COM1` are refused. | On Unix, `Root.Chmod`, `Root.Chown`, and `Root.Chtimes` can act on a link if the target is swapped during the call. |
| The root follows its folder when the folder is moved. | A process that may write inside the folder is not stopped. Rules 4, 5, and 9 cover that. |

What follows for mirror: the storage folder has no mount points inside, mirror creates no symbolic links in it, and a
file gets its mode when it is created, not by a later `Chmod`.

### Windows

Windows has no mode bits. `os.Chmod` uses only the owner-writable bit there
([package os](https://pkg.go.dev/os#Chmod)), and a folder created without a security descriptor inherits the ACL of its
parent ([CreateDirectoryW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createdirectoryw)).
The storage folder has an ACL that grants access to the service account, `SYSTEM`, and `Administrators` only, with
inheritance from the parent folder turned off. Files and folders below inherit it. mirror refuses to start if the ACL
grants access to another account. mirror sets and reads the ACL with
[`golang.org/x/sys/windows`](https://pkg.go.dev/golang.org/x/sys/windows)
([decision 0025](../decisions/0025-windows-acl-with-x-sys.md)).

### Pulls without a token

`mirrors.<name>.pull_without_token` is off by default and is set per mirror (`docs/use/config-reference.md`). With it
on:

- A request without a token gets every file the mirror serves, also a file mirror has to fetch first.
- Every check and rules 1 to 10 stay in force. The audit log names the address of the client in place of a token.
- Three limits bound the use of the disk: the cache limits (`cache.max_size`, `cache.min_free_disk`, and eviction),
  the size limit per file (`cache.max_artifact_size`), and the request limits of the repository port.
- Filling the cache evicts the blobs of other requests. Their hash records stay (rule 6), and pinned blobs stay.
- mirror warns at every start when such a mirror is served on an address that is not loopback.

### Quarantine and a released version

An admin can release one exact version that the feed reports as malware, if `policy.allow_malware_release` is on
([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)). The entry is `[[malware_releases]]` in
`docs/use/config-reference.md`, the scope `packages.release` is in `docs/concepts/05-roles-and-auth.md`, and the
reason code `malware-release` is in `docs/concepts/04-policy-model.md`.

- A release never moves a file out of quarantine, and no serve reads from `quarantine/`.
- For a released version, mirror fetches the file again from the upstream through the write path. It must match the
  hash record, or the request fails with `hash-mismatch`.
- If the upstream no longer has the file, the version cannot be served. The request fails with `not-found`
  (`docs/concepts/04-policy-model.md`), and the message says that the upstream no longer has the file.
- The fetched copy is a blob under `blobs/` like any other, next to the copy in quarantine.
- When the release expires or is removed, the fetched copy goes to quarantine like any reported file. If the same
  file is there already, the copy is deleted.
- A release made through the admin API names the feed reports it answered. When a new report lists the version, the
  release no longer counts, and the version is blocked as `malware` again, with its files moved to quarantine.

## Write path

The write path runs when a requested file is not in the cache. It starts only after the token was checked, where the
mirror requires one, and the policy decided to serve (`docs/concepts/04-policy-model.md`).

| Step | Action | A crash here leaves | Removed by |
|---|---|---|---|
| 1 | Wait if another request already fetches the same file. One download runs per file, and a limited number run at once. A download that no request waits for any more stops after a grace time. | nothing | |
| 2 | Compare the size the upstream announces, if any, with `cache.max_artifact_size`. Run cleanup if the file does not fit within the limits. | nothing; evicted blobs keep their hash records | |
| 3 | Create `tmp/<random name>` with mode 0600. The call fails if the name exists. | an empty temp file | the next start |
| 4 | Download through the SSRF-safe client into the temp file and hash the bytes as they arrive. Stop at the size limit (`size-limit`) or the time limit (`upstream-unavailable`). | a partial temp file | the next start |
| 5 | Verify. The hash matches the upstream metadata (`download-mismatch` if not), and the sha256 matches the hash record if one exists (`hash-mismatch` if not). A file with no hash in the metadata does not pass (`hash-missing`). Then a check that reads inside an archive runs, if the package type has one (`download-invalid` if the file is not a valid archive). | an unverified temp file | the next start |
| 6 | Sync the temp file to disk. | a verified temp file | the next start |
| 7 | Rename the temp file to its name under `blobs/` and sync the folder. If the blob exists already, remove the temp file. | a blob without a database entry | the scrub |
| 8 | Create the hash record if the file is new, as a change of agreed state. Then record the blob and the use in the node state. | the same as step 7; a hash record that was written stays | the scrub |
| 9 | Serve the blob through the read path. | nothing | |

- A failure in steps 4 to 6 without a crash removes the temp file at once, and the client gets the error code.
- A check that reads inside an archive runs in step 5, after the hash of the file is verified and before the file
  gets its name under `blobs/`. It reads the temp file through the one package of rule 10 and writes nothing. A file
  over a limit is blocked with a reason code. Which package types have such a check is decided per package type. The
  check covers what mirror read; a client can read the same archive differently.
- A request that waited for a download another request started compares the blob with the hashes of its own
  metadata before step 9, as a serve from the cache does: the sha256 and the type hash with the hash record, and any
  other stated algorithm computed from the blob. A difference is a `hash-mismatch`.
- `hash-mismatch` raises an alert with the expected and the received hash. What the block means for later requests is
  in `docs/concepts/04-policy-model.md`.
- At start, before a port opens, mirror removes every file in `tmp/`. No download runs at that time.
- Outside Unix, `os.Rename` is not atomic ([package os](https://pkg.go.dev/os#Rename)). mirror does not depend on it:
  the target name is the hash of the content, and rule 4 checks the bytes before every serve.

## Read path

| Step | Action | If it fails |
|---|---|---|
| 1 | Check the token, where the mirror requires one. The policy decides again. | block with the reason |
| 2 | Look up the hash for mirror, package, version, and file in the database. | no blob: write path; the file is in quarantine and the version is released: write path, see [quarantine and a released version](#quarantine-and-a-released-version); the file is in quarantine otherwise: `quarantined`, and nothing is fetched |
| 3 | Open the blob through the cage. | file missing: record it as absent, raise an alert, write path |
| 4 | Hash the whole file and compare with the name and the hash record. Compare every hash the upstream metadata of this request states: the sha256 and the type hash with the hash record, and an algorithm the record does not hold computed from the file. | [mismatch](#on-a-mismatch); the request waits for the repair. A stated hash that differs: `hash-mismatch` |
| 5 | Write the audit log entry. | the request fails with `audit-unavailable`; nothing is sent |
| 6 | Send the bytes from the open file of step 4 and store the time of this serve. A range request gets its range after the whole file was verified. | the client gets a short response |

The read path writes no files, so a crash leaves nothing on disk. A crash in step 6 cuts the response short, and the
audit log entry of step 5 stays. A serve time that was not stored only makes the blob a candidate for eviction earlier.

Step 6 does not write the database for each request. A serve less than an hour after the time stored or queued for
the same mirror and blob is not recorded; any other serve waits in memory, and the node writes the waiting serves
once a minute in batches, and once more when it stops. The last serve that eviction sees is at most an hour early,
which is 1/24 of the shortest `cache.max_unused`. A crash loses the serves of at most one minute. A serve of a blob
that the database does not know yet records the blob, since its hash was checked before the bytes went out.

## Eviction

A blob is used when a client is served from it. A cleanup run evicts in this order:

1. Uses that were not served for longer than the `cache.max_unused` of their mirror.
2. If the free disk is below `cache.min_free_disk`: blobs of all mirrors, least recently used first, until the limit
   holds.
3. If the blobs exceed the global `cache.max_size`: the same order, until the limit holds.
4. If the blobs of one mirror exceed its own `cache.max_size`: the uses of that mirror, least recently used first.

Steps 2 and 3 use one order. When both limits are hit, the run evicts until both hold: the stricter limit decides how
many blobs go, not which go first. The free disk comes first because the database and the audit log need that space.

Never evicted: a blob of a pinned package or version, a blob of a mirror in `keep`, and a blob that is being sent
(the run skips it). A quarantined file is not in the cache. Eviction removes the file and its entry in the database;
the hash record, the audit log, the metadata, and the pin stay.

Each ended use writes a `cache.evict` audit log entry with the sha256, the size, the reason, and whether the file was
deleted or another mirror still uses it. The run writes the entry as `system`; it is one transaction per blob, and
the file is deleted last in it, so a file that cannot be deleted leaves the database as it was. A blob that no mirror
uses, such as one of a removed mirror, is deleted with an entry that names no mirror. `evictBlob` and
`mirror cache evict` evict on request, as the person who asked: a pin refuses them, and a mirror in `keep` does not.
They too evict each blob in a transaction of its own. A blob that is being sent stays as it was: `evictBlob` gets
`wrong-state`, and `mirror cache evict` evicts the other blobs and prints how many stay.

Pins:

- A pin names a package or one version, in one mirror. It is set through the admin API (`docs/concepts/08-api.md`)
  and on `docs/screens/storage.md`; who may set it is in `docs/concepts/05-roles-and-auth.md`.
- A pin fetches nothing. It applies once the file is in the cache.
- Pinned blobs count for `cache.max_size`.
- A pin does not change a decision: a blocked version is not served, and a version reported as malware is quarantined.

### A removed mirror

Removing a mirror is one operation and one transaction. It removes the settings of the mirror, the allow and deny
entries on the mirror, exemptions, releases, pins, and the limits of pull tokens to it, and closes each open request
for an exemption on it (a request is never deleted). A pull token limited to that mirror alone is revoked
([tokens](05-roles-and-auth.md#tokens)). The removal of entries and exemptions counts as a change of the policy.
The entry `mirror.remove` of the audit log counts each kind of removed row and names up to 50 ids of each. Its uses
of blobs end with it: a blob that no other mirror uses is evicted at the next cleanup run, and a blob that another
mirror uses stays. The hash records and the audit log stay
([fixed rules](#fixed-rules), rules 6 and 7): a mirror added again under the same name gets no new first download
for a file that was seen before.

### When the limits cannot be met

This is the full disk: a file must be stored, and a limit would still be broken after the cleanup run evicted
everything it may evict, or the write fails for lack of space. A start in this state is not refused.

- Blobs in the cache are served as before.
- A file that is not in the cache goes through steps 1 to 6 of the write path, is served from the verified temp file,
  and is removed. Temp files may use the reserve of `cache.min_free_disk`.
- If the temp file cannot be written, the request fails with `storage-full`. Nothing unverified is sent. A store
  that fails for lack of space after the temp file was written serves the verified temp file. Before it is served,
  the temp file is hashed again.
- mirror raises `storage-full`, which names the setting of the limit, the mirror of a limit of a mirror, the limit,
  and the bytes the file would need; a write that failed for lack of space names `storage.dir`. It raises at most
  once a minute. The alert ends when a file is stored again ([alerts](12-alerts-and-metrics.md)): each file that is
  not in the cache tries to be stored.
- Before a store, a file that does not fit starts a cleanup run that leaves room for it. A mirror in `keep` evicts
  nothing for it, and a file that the run cannot make room for is served without being stored. A file that another
  mirror stored already takes no room.
- The run evicts nothing when evicting all it may would still not make the room, and a file larger than a
  `cache.max_size` starts no run. After a run that could not make room, a file of the same mirror and at least the
  same size starts no run for one minute.
- Hash records and audit log entries are still written. A request whose audit log entry cannot be written fails
  with `audit-unavailable`.

## Scrub

| Question | Answer |
|---|---|
| What it reads | every file under `blobs/` and `quarantine/`; it compares the sha256 with the name and, for a blob, with the hash record |
| How often | every file once per `cache.scrub_interval` (7 days), longest unchecked first; after a restart the pass continues |
| How fast | one file at a time, at most `cache.scrub_rate` (32 MB per second); 50 GB take about 26 minutes |
| A pass does not finish in the interval | an alert with the measured duration; the pass continues |
| A file under `blobs/` without a database entry | removed; it is the leftover of a crash in step 7 or 8 of the write path |
| A database entry without a file | recorded as absent, with an alert |

### On a mismatch

The same steps apply when the scrub or step 4 of the read path finds a blob whose hash is wrong.

1. Block. The file moves to `quarantine/` under the hash of the bytes found, with the code `blob-damaged`, and the
   database records the blob as absent. It is not served again. The node records the file in quarantine with the
   cause `blob-damaged` and the expected hash, so `listQuarantinedFiles` shows it.
2. Alert. It names the file, the expected hash, the hash found, and whether the scrub or a serve found it.
3. Fetch again. mirror fetches the file once through the write path, with no client request behind it (rule 11).
4. Compare with the hash record. A match stores the file, and the alert is marked as repaired. A different hash means
   the upstream now delivers other content: the file is blocked with `hash-mismatch`, and nothing is stored.
5. If the upstream is down, the blob stays absent. The next request for the file starts the write path.

## Metadata cache and file cache

| | Metadata | Files |
|---|---|---|
| Examples | the npm document of `left-pad`, the PyPI page `/simple/requests/`, the Go list `golang.org/x/text/@v/list`, an OCI tag, the APT file `InRelease` | `left-pad-1.3.0.tgz`, the Go zip of `golang.org/x/text` v0.14.0, an OCI blob by digest |
| Changes upstream | yes, with every release and every removal | no; the hash record enforces it |
| Lifetime | `cache.metadata_ttl`, then it is fetched again | none; a blob stays until it is evicted |
| Stored as | a blob, replaced by the next fetch; evicted like any blob and then fetched again | a blob |
| Check | size and time limits at the fetch; the policy on every response | the hash before the store and before every serve |

mirror stores metadata as received and applies the policy each time it answers. A cooldown that ends or a new feed
report takes effect without a new fetch. Which responses of a package type count as metadata is in the concept of that
package type (planned).

### Stale metadata when an upstream is down

"Down" means no connection, a timeout, a TLS failure, or a 5xx status. A 404 or 410 is an answer: the package or
version is gone, and mirror passes that on.

| `cache.stale_if_down` | Behavior once the lifetime is over and the upstream is down |
|---|---|
| off (default) | A request that needs metadata fails with `upstream-unavailable`. A request for a cached file by its exact version is still served: the decision uses the stored publish time and the hash record. |
| a time | Metadata is served for at most that time past its lifetime. The policy and the feed still apply to every response. mirror raises an alert when this starts. |

What stale metadata risks:

- A version that the upstream removed as malware stays visible, and installable if it is cached, until the upstream is
  back or a feed lists it.
- Whoever can cut the connection between mirror and the upstream can cause "down" on purpose and freeze the version
  list.
- New versions do not appear, including security fixes.

The setting is off by default because an unknown state means block ([AGENTS.md](../../AGENTS.md), rule 2). An admin
who turns it on accepts these risks so that clients can resolve versions during an outage.

## Encrypted blobs

mirror encrypts the blobs of an upstream that needs credentials, with AES-GCM from
[`crypto/cipher`](https://pkg.go.dev/crypto/cipher), and stores all other blobs as they are
([decision 0026](../decisions/0026-encrypt-blobs-from-private-upstreams.md)). The format is in
[decision 0072](../decisions/0072-chunk-format-of-encrypted-blobs.md).

- What is encrypted: every file and every metadata document of such an upstream. A blob that a public upstream also
  sent is stored once; whichever copy was stored first stays.
- The feature ships together with credentials for upstreams. Until then mirror has no upstream with credentials and
  stores no encrypted blob.
- A file is split into chunks of 64 KiB, and each chunk is sealed under a key of its own for the file, with its
  place in the file. A changed, cut, reordered, or swapped chunk fails.
- The name and the hash record are the sha256 of the bytes the upstream sent, with and without encryption. Rules 1,
  4, and 5 decrypt an encrypted blob and hash its content; a serve opens each chunk again before it sends it.
- The key is the file `blob.key` next to the database key. The storage folder holds `blob-key-id`, a value derived
  from the key. A start with another key, or with no key, on a folder that has encrypted blobs is refused, and no
  blob is moved. Replacing a lost key is a step of the operator (planned); the encrypted blobs are then fetched
  again and must match their hash records.
- A missing key or a cipher that cannot run is an error of the process: the read and the scrub refuse the file and
  move nothing. Only a chunk that fails its tag, or a file that breaks the format, goes to quarantine.
- Encryption protects a copy of the storage folder, such as a backup or a snapshot. The copy still shows the sha256
  and the size of each file. An attacker who is the service user or root on the running host has the key.

## Open decisions

The open decisions of this page are decided: blob encryption by
[decision 0026](../decisions/0026-encrypt-blobs-from-private-upstreams.md), its chunk format by
[decision 0072](../decisions/0072-chunk-format-of-encrypted-blobs.md), and the ACL on Windows by
[decision 0025](../decisions/0025-windows-acl-with-x-sys.md).
