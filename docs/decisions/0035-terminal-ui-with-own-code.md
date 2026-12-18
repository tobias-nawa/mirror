# 0035: A terminal UI from the first version, in our own code on golang.org/x/term

## Context

Three groups work with mirror: the people who run the machine, the admins who set the policy, and the users and
systems that pull packages. The admins have the admin web UI, the users have the user port. The people who run the
machine need a view of the service and of the machine that works over a remote shell, also when both web UIs are
turned off.

Alternatives considered:

- Commands only. Enough for scripts, but no view that stays open and updates.
- A terminal UI module. It brings its own model of screens and several further modules for a handful of pages.
- No module at all. Switching the terminal to raw input and reading its size differ per operating system and need
  system calls of our own.

## Decision

Decision: mirror has a terminal UI from the first version, written in our own code, with
[`golang.org/x/term`](https://pkg.go.dev/golang.org/x/term) for raw input and the size of the terminal, because a
few calm pages need little drawing code, and the one module is from the Go project and requires only
`golang.org/x/sys`, which the build already has.

- The pages of the first version: status, cluster, updates, database and backups, certificates, help.
- A page shows what the operator of the machine needs: load, memory, disk, reachability, backups, certificates,
  updates, and the state of the cluster. Numbers of the policy belong to the admin web UI.
- The cluster block is always shown. A single node is a cluster of one.
- Keywords and numbers in aligned columns, no sentences. A sign stands next to a row only where something is wrong,
  and color is never the only signal.
- 16 colors by role, and [`NO_COLOR`](https://no-color.org/) is respected. The smallest size is 80 by 24.
- The terminal UI is in English and German from the files of
  [decision 0028](0028-web-ui-languages.md). The output of commands stays in English.
- It reaches mirror through the local socket ([decision 0034](0034-local-socket-for-commands.md)).
- Text from outside mirror is cleaned of control sequences before it is drawn.

## Consequences

- One dependency, `golang.org/x/term`, with a pin and a license entry when the code arrives
  ([decision 0001](0001-go-static-binary-few-dependencies.md)).
- Drawing, layout, and key handling are our code, with tests: a page is a function from state to lines, and
  snapshots at several sizes are stored, with and without color.
- Decision 0028 named the two web UIs as the only translated parts. The terminal UI is added to them.
- Every page has a mockup in `docs/screens/` before its code.

## Status

Accepted.
