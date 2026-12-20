# 0059: A release runs with its cluster version and the one before, and a person raises it

## Context

Nodes of a cluster are upgraded one at a time, so for a while they run different releases. A command that a node does
not know stops that node, and a command that two releases apply differently splits the agreed state
([decision 0033](0033-cluster-with-a-quorum-and-own-consensus-code.md)). The way back of
[decision 0030](0030-migrations-at-start-after-a-backup.md), restoring a backup and starting the old binary, does not
hold for a member of a cluster, so the old release must still run with the cluster after a node was upgraded.

Alternatives considered:

- The release number decides which nodes run together. Every release would close the way back, also one that changed
  nothing between the nodes.
- mirror raises the cluster version by itself a set time after the last node was upgraded. No step for a person; the
  way back closes at a moment nobody chose.
- A person raises it with a command.

## Decision

Decision: the agreed state holds a cluster version, a number of its own; a release runs with the cluster version it
brings and with the one before it, and a person raises it with `mirror cluster finish-upgrade` after every node runs
the new release, because raising it closes the way back to the old release, and the person who runs the upgrade
chooses that moment.

- A release raises the cluster version by at most 1, and only when it adds a command kind, a command version, a
  message on the cluster port, a format of the full copy, or a change to the serving rule or a policy check that must
  hold on every node at once.
- The leader never appends a command above the cluster version.
- A node whose release cannot run with the cluster version refuses to start or to join, and names the release it
  needs.
- The command is refused while any node, serve-only nodes included, runs a release that does not bring the new
  version. It names the releases that can no longer join afterwards.
- Nodes on different releases for 24 hours, or a cluster version that is not raised 24 hours after every node could
  run it, raise `version-skew`.

## Consequences

- An upgrade ends with one more command. Until it runs, a new block or a stricter check that needs the new cluster
  version is not in force.
- An upgrade that skips a release which raised the cluster version is refused; that release is installed first.
- A recorded log is replayed by two releases in the tests, so an apply that gives another result is found before a
  release.

## Status

Accepted.
