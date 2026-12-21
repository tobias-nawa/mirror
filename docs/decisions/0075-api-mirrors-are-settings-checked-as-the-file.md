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
JSON value. Before a change is stored, and at each start and reload, its keys are written as a `[mirrors.<name>]`
table below the global and type levels in force and loaded with `config.Load`, because then the rules of the file
apply unchanged. A finding names the member of the request. `upstream_ca_pem` takes 1 to 10 `CERTIFICATE` blocks and
nothing else, and the audit log records its SHA-256, not the text.

A mirror of the config file is read only through the API: `updateMirror` and `deleteMirror` answer `set-in-file`.
`upstream_secret` is refused: a value that starts with `file:` or `env:` gets `secret-reference-refused`, any other
value `invalid-request`, until decision 0026 is built. No secret is stored.

A new or changed upstream gets one test request through the SSRF-safe client with the settings of the mirror. The
change is put in force under the reload lock, so a reload and a change of a mirror never run into each other.

## Consequences

- A rule added to the loader applies to mirrors of the API without more code.
- A mirror of the database that stops passing the checks, for example after the file raised the cooldown of its
  type, is left out at the start or reload and logged; it is not served until an admin changes it.
- A name that the file starts to define wins over the rows of the database; removing those rows is issue #30.
- Upstream credentials through the API wait for decision 0026.

## Status

Proposed.
