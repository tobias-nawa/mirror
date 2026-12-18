# Overview

mirror is a server that sits between your machines and the public package registries. A package client such as `go`,
`pip`, or `npm` asks mirror instead of the registry. mirror fetches the package, checks it, keeps a copy, and decides
by policy whether the client may have it.

This document explains what mirror does, which words the project uses, and what it protects against. Every later
concept document uses the terms defined here.

## What it does

1. Holds back new versions. A version that was published less than the cooldown period ago (3 days by default) is
   hidden from clients, because a fresh release is the one most likely to be compromised. The reasons and the numbers
   are in [decision 0005](../decisions/0005-default-cooldown.md).
2. Checks hashes. A file is served only after its hash matched the upstream metadata. mirror remembers the hash of
   every file it has seen. If the same version later arrives with other content, it is blocked.
3. Blocks known malware. Versions reported in a malware feed are blocked, including copies already in the cache.
4. Keeps a copy. Files are cached, so builds are faster and keep working when a registry is down.
5. Records what happened. Every block, every exemption, every change of settings, and who pulled what is written
   to an audit log.

## What it is not

- Not a scanner. mirror does not read or run package code. It acts on publish times, hashes, and reports from feeds.
- Not a registry of its own. Publishing your own packages to mirror is not planned for the first versions.
- Not a wrapper on the developer machine. It is a server; a client that is pointed at a public registry bypasses it.
  Blocking direct access to registries is a network setting of the operator.

## How a request flows

```text
  package client                      mirror                               upstream
  (go, pip, npm, ...)                                                      (a public registry)

        |  1. which versions exist?   +---------------------------+
        |---------------------------->| repository port           |
        |                             |  2. check the token       |
        |                             |  3. metadata from cache,  |  4. fetch through the
        |                             |     or from upstream -----|---->  SSRF-safe client
        |                             |  5. policy decides for    |
        |                             |     every version         |
        |  6. list without the        |                           |
        |     blocked versions        |                           |
        |<----------------------------|                           |
        |                             |                           |
        |  7. give me this file       |  8. policy decides again  |
        |---------------------------->|  9. blob from cache, or   | 10. fetch, with size
        |                             |     from upstream --------|---->  and time limits
        |                             | 11. verify the hash       |
        | 13. the file, or an error   | 12. write the audit log   |
        |     with the reason         |                           |
        |<----------------------------|                           |
                                      +---------------------------+

  developer (browser or script) ----> | user port: user web UI and user API    |
  admin (browser, script, or the  --> | admin port: admin web UI and admin API |
  command line)
```

Steps 5 and 8 are the same decision, made twice on purpose: a client that already knows a file URL, for example from
a lockfile, skips step 1.

The three ports are three separate servers in one program ([decision 0015](../decisions/0015-three-ports.md)), by
default on 6477, 6478, and 7377 ([decision 0022](../decisions/0022-port-numbers.md)). On the user port a developer
sees why a version is blocked, asks for an exemption, and manages their own tokens. Nothing that changes settings is
reachable on the repository port or the user port. Every port binds to loopback by default and uses TLS, with a
certificate from a certificate authority that mirror creates itself, unless the operator chose another mode for the
port ([decision 0019](../decisions/0019-tls-on-by-default.md)).

## Terms

| Term | Meaning |
|---|---|
| upstream | A registry or repository that mirror fetches from, such as `proxy.golang.org` or `pypi.org`. Everything an upstream sends is treated as hostile input. |
| package type | The protocol family of a package: Go module, PyPI, npm, OCI, Cargo, Maven, NuGet, or a Linux distribution format. |
| adapter | The part of mirror that speaks the protocol of one package type. |
| mirror (the program) | This software. |
| a mirror | One named entry an admin creates: a package type, an upstream, and a policy. Clients reach it at `/<type>/<name>/` on the repository port. |
| package | A named unit in a package type, such as the npm package `left-pad`. |
| version | One release of a package. Policy decisions are made per version. |
| file | One downloadable part of a version, such as a wheel or a tarball. A version can have several files. |
| metadata | What a registry says about a package: its versions, their files, hashes, and publish times. |
| publish time | When the upstream says a version was published. Where a package type has none, the concept for that type says what is used instead. |
| policy | The rules that decide whether a version is served: cooldown, allow and deny lists, exemptions, and feed results. Policies inherit: global, then package type, then mirror, then package. |
| cooldown | The time a version must have been public before mirror serves it. |
| decision | The result of the policy for one version: serve or block, always with a reason. |
| reason code | The stable short name of a reason, such as `cooldown-active`. The client error, the web UIs, the APIs, and the audit log use the same code. |
| block | A version or file is not served. The client gets an error that names the reason. |
| exemption | A recorded exception that lets one exact version through before its cooldown ends, or although the upstream gives no publish time. It has an owner, a reason, and an expiry date, and lifts no other check. |
| deny entry | An entry in a deny list: a package, a name prefix, or one exact version that is never served. It has a reason. |
| allow entry | An entry in an allow list: a package or one exact version that is let through before its cooldown ends, without an expiry date. It has a reason and lifts no other check. |
| feed | An outside list of known malicious packages that mirror checks versions against. |
| quarantine | The state of a file that is blocked for a security reason but kept for analysis. A quarantined file is never served. |
| private namespace | A name or name prefix declared as internal. mirror never asks an upstream for it. The one exception is a mirror that an admin names to serve the namespace from an internal upstream ([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)). |
| blob | A stored file, named by the sha256 of its content. |
| storage folder | The one folder that holds blobs, files that are being downloaded, and quarantined files. The database is outside it. |
| hash record | The hash mirror stored for a file the first time it saw it. It outlives the cached copy. A later file with the same name and version must match it. |
| pin | An admin's instruction to keep a version in the cache; cleanup never removes it. |
| eviction | Removing a blob from the cache to stay within the cache limits. The hash record stays. |
| token | A secret that identifies a machine or a pipeline to the repository port, or a script to the user API or the admin API. |
| user | A person who logs in to the user web UI or the admin web UI. |
| role | A set of permissions given to a user or a token. |
| operator | The person who runs mirror on its host: installs it, writes the config file, and uses the command line. |
| setup code | A one-time secret that mirror writes to a file on the host at the first start. The setup wizard asks for it before it creates the first admin. |
| audit log | The append-only record of decisions, changes, and downloads. |
| alert | An audit log entry that mirror shows to admins until one of them acknowledges it. Other delivery channels are not defined yet. |
| dry run | A policy mode that records what would be blocked and blocks nothing. |
| repository port | The server that package clients use. Read only. |
| user port | The server for the user web UI and the user API: what a reader or a developer may do. Nothing on it changes settings. |
| admin port | The server for the admin web UI and the admin API. Only here can settings, users, and policy be changed. |

"Pin" is used only for the cache. The remembered hash is always a "hash record", never a "pin".

## Threat model

### What is protected

- The machines and pipelines that install packages through mirror.
- The cache: what is in it must be exactly what the upstream published.
- Credentials for private upstreams, tokens, and user passwords.
- The policy and the audit log.

### Attackers and what stops them

| Attacker | Example | Controls |
|---|---|---|
| Publishes a malicious version to a public registry | stolen maintainer account, typosquat, a package made to be malicious | cooldown, malware feed, private namespaces, exemptions only for exact versions |
| Changes a file that was already published, or sits between mirror and the upstream | compromised registry or CDN, moved tag | hash check against the metadata, hash records, HTTPS to every upstream on a public address |
| Sends hostile responses to mirror itself | redirect to an internal address, oversized file, crafted file name, archive bomb | SSRF-safe client, size and time limits, file names never built from upstream input, archives never extracted to disk or run, and read only in memory with limits |
| Can reach the repository port without a token | another machine in the network | login required by default, no admin routes on that port, rate limits, TLS by default |
| Holds a stolen client token | leaked pipeline secret | tokens are read only, can be revoked, and every use is in the audit log |
| Can reach the user port | a developer account that was taken over, cross-site request from a browser | login, roles, cross-origin protection, no route that changes settings |
| Can reach the admin port | cross-site request from a browser, exposed port | loopback by default, login, roles, cross-origin protection |
| Has another account on the same host | shared server | files readable only by the service user, encrypted database, secrets stored as references |
| A well-meaning admin makes a mistake | broken config, allow entry that is too wide | refuse to start on a broken config, exemptions expire, a reason for every allow entry, dry run, audit log |

### Trust boundaries

1. Upstream to mirror. Hostile. Nothing from an upstream is trusted before it is verified.
2. Client to repository port. Authenticated by default, read only. An admin can allow pulls without a token for a
   mirror ([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)).
3. User to user port. Authenticated, role based. A user changes only what is their own.
4. Admin to admin port. Authenticated, role based, loopback by default.
5. mirror to its disk. Protected by file permissions of the operating system and by encryption of the database.
6. Config file to mirror. Trusted. Whoever can write the config file controls mirror.

### What mirror relies on

- The first time mirror sees a file, it trusts the hash the upstream gives. A file that was already malicious at
  that moment gets a hash record like any other.
- The publish time comes from the upstream. For Go modules it is the commit time, which the author controls.
- The malware feed is trusted to be correct.

### Out of scope

- Malicious code that stays unnoticed for longer than the cooldown and is in no feed. mirror does not analyze code.
- An attacker who controls the host mirror runs on, or an admin account. They decide what is served.
- Clients that do not go through mirror.
- Signature checks of Linux distribution packages. The package manager on the client keeps doing them; mirror passes
  the signed metadata through unchanged.
- Known vulnerabilities in legitimate packages. A vulnerability policy is planned for a later version.
- Denial of service beyond basic limits on size, time, and request rate.

## Rules that never bend

The full list is in [AGENTS.md](../../AGENTS.md). The three that shape every concept:

1. A file leaves mirror only after its hash was verified. A mismatch is a block, never a warning.
2. When something is unknown or broken, mirror blocks or refuses to start, and says why.
3. A default that protects is changed only by a recorded decision.
