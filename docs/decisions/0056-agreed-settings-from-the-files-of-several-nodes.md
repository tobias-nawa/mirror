# 0056: In a cluster, a reload proposes the agreed settings of a node's file, and a start does not

## Context

The config file is an equal to the web UI ([decision 0007](0007-config-file-equal-to-web-ui.md)): a value that the
file sets for an agreed setting is applied like a change from the admin API, at the start and at a reload. In a
cluster every node has a file of its own, and agreed settings must be one value on every node
([decision 0033](0033-cluster-with-a-quorum-and-own-consensus-code.md)). Two nodes with different files would each
try to put their values in force.

Alternatives considered:

- Every start and every reload proposes the file's agreed settings. A node that starts with an old file rolls back a
  change, such as a deny entry, that another node's file added.
- Agreed settings in a file are refused in a cluster. No file can roll anything back, and teams that deploy one file
  to every node lose the file as the place of their policy.
- A reload on one node proposes the file's agreed settings, and a start of a member never does.

## Decision

Decision: in a cluster, `mirror config reload` on a node proposes the agreed settings of its file as one command, a
start of a node that has other members never proposes them, and a node whose file differs from the agreed state raises
`config-differs`, because a person then decides each change, a node that restarts with an old file changes nothing,
and teams keep one file as the whole policy.

- The command carries the node as the source. The values are marked as set by a file, as on a single node.
- A reload that would change a value that the file of another node set names that node and asks for confirmation.
- A single node proposes its file at its start, as before.
- A file that sets no agreed setting is not compared and raises nothing.
- `database.ignore_settings` is an agreed setting in a cluster, so every node ignores the same settings of the
  database.

## Consequences

- Teams that deploy one file to every node reload it on one node; the other nodes then show no difference.
- A node with an old file shows `config-differs` until its file is updated. It serves with the agreed state.
- `database.ignore_settings` sits in `[database]`, a table of start settings, and is the one agreed key there. The
  reference says so.

## Status

Accepted.
