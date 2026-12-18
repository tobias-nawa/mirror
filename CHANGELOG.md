# Changelog

All notable changes to mirror are written here, newest first, in the form of
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Write for the user, in short lines.

## Versioning

mirror follows [Semantic Versioning](https://semver.org/). Before 1.0.0 the public interface is not frozen: **a minor
version (0.Y.0) may contain breaking changes**, and each one is listed under "Changed" or "Removed" with what to do. A
patch version (0.Y.Z) fixes bugs and does not break the interface. From 1.0.0 a breaking change raises the major
version.

The public interface is:

- the admin API under `/api/v1`,
- the config file: its keys, values, and defaults,
- the commands and options of the `mirror` command line,
- the URL layout of the package endpoints on the repository port: `/<type>/<mirror-name>/`.

Not part of it: output texts of the programs, the layout of the web UI, the audit log's text form, the on-disk layout of
the cache, and internal code.

## [Unreleased]
