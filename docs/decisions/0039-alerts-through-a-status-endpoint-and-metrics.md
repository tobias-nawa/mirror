# 0039: Alerts reach the operator through a status endpoint and a metrics port

## Context

mirror raises alerts in many cases: a changed hash, an old copy of the malware feed, a full disk, a node that cannot
be reached, a new version of mirror. The admin web UI and the terminal UI show them to a person who looks. An
operator also needs them in the monitoring system the team already runs, at night and with several installations.

Alternatives considered:

- mirror sends alerts itself, by web hook or mail. Each channel needs addresses, secrets, retries, and the SSRF-safe
  client for one more kind of request.
- Metrics on the admin port. The monitoring system would then need to reach the admin port, which binds to loopback by
  default.

## Decision

Decision: in the first versions mirror offers its alerts and numbers for a monitoring system to read, through a status
endpoint and a separate metrics port, and sends nothing itself, because every team that needs alerts at night runs a
monitoring system that already routes them, and reading needs no outbound connection and no stored secret.

- The status endpoint is on the admin port, behind a login or a token with its own scope. It lists the active alerts
  and the state of each check.
- The metrics port is off by default ([decision 0038](0038-port-numbers-by-first-digit.md): 20477). When it is on, it
  needs TLS and a token with its own scope, and serves numbers in the
  [OpenMetrics text format](https://prometheus.io/docs/specs/om/open_metrics_spec/), written by our own code.
- Active alerts are also metrics, so the monitoring system can raise them.
- No metric names a package, a user, a token, or a client address.
- Sending alerts by web hook or mail is a later decision.

## Consequences

- An operator without a monitoring system sees alerts in the admin web UI, the terminal UI, and the log.
- This changes one consequence of [decision 0015](0015-three-ports.md): metrics have their own port. Detailed health
  stays on the admin port.
- The concept document for alerts lists every alert with what raises it and what clears it.

## Status

Accepted.
