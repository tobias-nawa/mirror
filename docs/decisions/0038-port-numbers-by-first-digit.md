# 0038: Five default ports that end in 477

## Context

mirror has three ports for people and clients ([decision 0015](0015-three-ports.md)), a port between the nodes of a
cluster ([decision 0033](0033-cluster-with-a-quorum-and-own-consensus-code.md)), and a port for metrics
([decision 0039](0039-alerts-through-a-status-endpoint-and-metrics.md)).
[Decision 0022](0022-port-numbers.md) chose 6477, 6478, and 7377. Two ports next to each other can be opened by one
firewall range by mistake, and 7377 contains 737, a number on the
[ADL list of hate symbols](https://www.adl.org/resources/hate-symbols/search).

A number has to be above 1023, below the range that operating systems use for outgoing connections
([RFC 6335](https://www.rfc-editor.org/rfc/rfc6335), section 6), unassigned in the
[IANA registry](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml), not
on the list of ports that browsers refuse ([Fetch standard](https://fetch.spec.whatwg.org/#port-blocking)), not in
the range 9100 to 9999 that monitoring exporters use by convention
([list of default exporter ports](https://github.com/prometheus/prometheus/wiki/Default-port-allocations)), and
free of number codes of extremist groups on the ADL list and in the
[bpb glossary of number codes](https://www.bpb.de/themen/rechtsextremismus/dossier-rechtsextremismus/500822/zahlencodes/).

## Decision

Decision: the default ports end in 477, and the first digits name the purpose, because no two ports are then next to
each other, one pattern is easy to remember, and all five numbers meet the conditions above.

| Port | Purpose | Default state |
|---|---|---|
| 6477 | repository port, for package clients | on, on loopback |
| 5477 | user port, user web UI and user API | on, on loopback |
| 4477 | admin port, admin web UI and admin API | on, on loopback |
| 10477 | cluster port, between the nodes | closed |
| 20477 | metrics port | off |

- Every port binds to loopback until the operator names other addresses, as before. Only the numbers change.

- 6477 spells "MIRR" on a phone keypad.
- Each number is a default. An operator can set another one per port.
- The cluster port opens when an operator asks for it with a command or a key in the terminal UI
  ([decision 0035](0035-terminal-ui-with-own-code.md)), without a restart. The change is written to the audit log and
  raises an alert. This is the one listener that is not a start setting of the config file, because adding a node
  should not need a file edit and a restart on the first node.

## Consequences

- Documents, examples, the default config file, and the installer use these numbers.
- The ports a person types are four digits; the ports only machines use are five digits.
- The lists that were checked are not complete. A number can be assigned to another service later.
- This record replaces decision 0022.

## Status

Accepted.
