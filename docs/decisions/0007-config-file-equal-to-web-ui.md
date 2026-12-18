# 0007: The config file is an equal to the web UI

## Context

mirror must run headless, with the web UI turned off, and must also be manageable through the UI. Two sources of
settings can disagree.

## Decision

Decision: everything the web UI can do can also be done from the config file or the command line, because a deployment
without the UI must be fully manageable.

- The mirror runs without a config file, using built-in safe defaults.
- Settings that come from the file are shown read-only in the UI. Only settings missing from the file can be changed in
  the UI, and they are stored in the database. This way there is only one source of truth for each setting.
- A broken config file stops the start with the line and the reason (fail closed).
- Secrets are not written in the file. The file refers to a file path or an environment variable.
- The file has a version number and a schema.
- Users and tokens are managed through command line subcommands.

## Consequences

- Every new setting needs a place in the file, the command line, and the UI.
- The file format is an open decision.

## Status

Accepted.
