# 0034: Commands and the terminal UI reach the running mirror through a local socket

## Context

An operator of the machine must be able to see the state of mirror and to act on it without the admin web UI and
without the admin API: create the first account, reload the configuration, start a backup, add a node. The
encrypted database has no write-ahead log, so a second process that writes has to wait for the server, and under
load it does not get a turn. With several nodes, a change must pass through the agreement between the nodes
([decision 0033](0033-cluster-with-a-quorum-and-own-consensus-code.md)), and a write next to the server would
bypass it.

Alternatives considered:

- The command opens the database itself. No listener, but two writers on one file, and no path through the
  agreement between nodes.
- The command calls the admin API on loopback. It needs the admin port and the API turned on, and a token that
  lies in a file.

## Decision

Decision: commands and the terminal UI talk to the running mirror through a local socket on the same machine,
because the serving process then stays the only writer of the database, every change takes the same path as a
change from the admin API, and no network port and no stored token is needed.

- The socket is a [Unix domain socket](https://pkg.go.dev/net#UnixListener) in a folder that only the service user
  and the members of one named group of the operating system can open.
- Who may open the socket may act as an operator of the host. The audit entry names the operating system user where
  the system reports it.
- Every action of the terminal UI is also a command.
- A command that needs the running mirror says so when mirror is not running. Commands that only read or check a
  file, such as the check of the config file, work without it.
- The socket carries the same service calls as the admin API. It has no route of its own into the database.

## Consequences

- No second process writes the database while mirror runs.
- The rights on one folder decide who can operate mirror on the host. The installer creates the folder and the
  group, and mirror refuses to start when the rights are wider.
- The roles and the configuration documents name the socket as the way for the command line and for a reload.
- The format of the calls on the socket is internal and can change between versions; the command and the server
  come from the same binary.

## Status

Accepted. On Windows the local socket is a named pipe ([decision 0047](0047-local-socket-names-the-caller-from-the-kernel.md)).
