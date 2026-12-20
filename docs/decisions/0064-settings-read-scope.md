# 0064: Settings and list entries are read with the scope settings.read

## Context

The admin API lists the settings and the entries that are merged by entry: deny entries, allow entries, private
namespaces, exemptions, releases of reported versions, and pins. `docs/concepts/05-roles-and-auth.md` names a scope
for each change, and none for these reads.

Alternatives considered:

- `status.read` for the settings. A monitoring token would read the whole configuration, with upstream hosts and
  the references of secrets, which the status endpoint never shows.
- Only the scope that changes a list. A script that checks the configuration for drift, or exports it for a review,
  would need a scope that changes the policy.
- One read scope per list. Seven scopes that differ in no risk.

## Decision

Decision: a new scope `settings.read` reads every setting and every list entry, and the scope that changes a list also
reads that list, because a read-only review needs no right to change the policy, and a monitoring token needs no view
of the configuration.

- `settings.read` belongs to security admin and admin. A machine token can hold it.
- A secret shows as its reference or as `(set in the database)`, never as its value.
- Storage and blobs are read with `status.read` or `cache.write`, requests for an exemption with
  `exemptions.approve`, quarantined files with `quarantine.read`.
- `packages.read` sees a mirror as a client does: its name, type, path, whether a pull needs a token, the state of
  its upstream, and its policy values. Every other key of a mirror, such as the upstream address and user, the
  private host, the CA, the file hosts, and owners and reasons, is read with `settings.read` or `mirrors.write` on the
  admin port (`getMirrorConfig`), because they describe the internal network and the people behind each exception.

## Consequences

- A review script holds one scope that changes nothing.
- A leaked token with `settings.read` reveals the policy, the upstream addresses, private namespaces, and the names
  of secret files and variables, and no secret.
- Follow-up work: a migration adds `settings.read` to the scopes a token can hold (table `token_scopes`), and
  `internal/auth` adds it with the role security admin.

## Status

Accepted.
