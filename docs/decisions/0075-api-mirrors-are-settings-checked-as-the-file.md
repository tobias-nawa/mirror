# 0075: A mirror added through the admin API is stored as settings and checked as a mirror of the config file

## Context

`createMirror` and `updateMirror` add and change mirrors without a restart
([configuration](../concepts/07-configuration.md)). Such a mirror must pass the same rules as a mirror of the config
file: https only, a private address only with `upstream_private_host` and its reason and owner, a cooldown not below
the one of its package type, and the reason and owner of every relaxed default. The schema also names
`upstream_secret`, while the config file refuses `upstream_auth` other than `none` until the files of such an
upstream are encrypted ([decision 0026](0026-encrypt-blobs-from-private-upstreams.md)).

| Option | Effect |
|---|---|
| A table of mirrors with its own checks | A second copy of every rule of the file, which can drift from the first. Needs a migration. |
| Rows of the settings table under `mirrors.<name>.`, loaded through the loader of the config file | One set of rules for both sources. No migration. |

## Decision

Decision: a mirror of the API is stored as one row of the settings table per key, `mirrors.<name>.<key>`, with a
JSON value, and before a change is stored, and at each start and reload, its keys are written as a
`[mirrors.<name>]` table below the global and type levels in force and loaded with `config.Load`, because then the
rules of the file apply to both sources unchanged and no migration is needed. A finding names the member of the
request. `upstream_ca_pem` takes 1 to 10 `CERTIFICATE` blocks and nothing else, and the audit log records its
SHA-256, not the text.

Decision: a mirror of the config file is read only through the API, and `updateMirror` and `deleteMirror` answer
`set-in-file`, because the file is the source of truth for what it defines (07). When the file starts to define a
name that the database holds, the start or reload that puts the file in force removes the rows, with an audit log
entry `mirror.remove` of the system that holds the old values.

Decision: `upstream_secret` is refused until the node stores secrets encrypted (issue #240), because the config file
refuses `upstream_auth` for the same reason ([decision 0026](0026-encrypt-blobs-from-private-upstreams.md)): a value
that starts with `file:` or `env:` gets `secret-reference-refused`, any other value `invalid-request`. No secret is
stored.

Decision: a new upstream, and a change of the upstream, its private host, its CA, or `upstream_plain_http`, gets one
test request through the SSRF-safe client with the settings of the mirror, because a change reaches another
upstream as a new mirror does. The change is put in force under the reload lock, so a reload and a change of a
mirror never run into each other.

## Consequences

- A rule added to the loader applies to mirrors of the API without more code.
- A mirror of the database that stops passing the checks, for example after the file raised the cooldown of its
  type, is left out at the start or reload and logged; it is not served until an admin changes it.
- The upstream state of `listMirrors` and `getMirror` is node state: the last fetch of this node, kept in memory.
- Upstream credentials through the API wait for issue #240.

## Status

Accepted.
