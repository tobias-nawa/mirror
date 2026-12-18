# 0022: The ports are 6477, 6478, and 7377

## Context

mirror has three ports ([decision 0015](0015-three-ports.md)). The number of the repository port ends up in the
settings of every client, so a later change breaks all of them, and the number is chosen once. A number has to be
above 1023, so that mirror needs no extra right to bind it, below the range that operating systems use for outgoing
connections ([RFC 6335](https://www.rfc-editor.org/rfc/rfc6335), section 6), not registered for another service,
and not on the list of ports that browsers refuse
([Fetch standard, port blocking](https://fetch.spec.whatwg.org/#port-blocking)).

Alternatives considered:

- Three numbers in a row. One firewall rule or one published range for the first two then opens the admin port too.
- Common HTTP ports such as 8080. They are taken on the hosts where mirror is most likely installed.
- No default. Every installation and every example then has to pick numbers.

## Decision

Decision: the defaults are 6477 for the repository port, 6478 for the user port, and 7377 for the admin port,
because all three are unassigned in the
[IANA registry](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml) for TCP
and UDP, meet the conditions above, and keep the admin port away from the two ports that a team opens.

- 6477 spells "MIRR" on a phone keypad.
- Each number is a default. An operator can set another one per port.

## Consequences

- Documents, examples, the default config file, and the installer use these numbers.
- An unassigned number can be assigned to another service later. A registration at IANA is possible follow-up work
  before version 1.0.0.
- A range rule that covers 6477 and 6478 does not reach the admin port.

## Status

Superseded by [0038](0038-port-numbers-by-first-digit.md).
