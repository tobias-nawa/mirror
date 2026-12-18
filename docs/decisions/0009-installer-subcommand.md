# 0009: The installer is a subcommand of the binary

## Context

Installing mirror as a service needs a system user, directories, a service definition, a database key, and a default
config file. A separate installer program would be a second thing to build, sign, and trust.

## Decision

Decision: the installer is a subcommand of the same binary (`mirror install` and `mirror uninstall`), because this adds
no second program and no extra dependency, and works on every supported system.

- A dry run is the default. It shows everything that would change and changes nothing.
- On Linux servers, the installer offers a dedicated system user, and asks before it creates one.
- The installer creates the database key file with mode 0600 and writes the commented default config.

## Consequences

- The exact behavior for each operating system is researched before it is built.
- The installer is built after the software runs locally.

## Status

Accepted.
