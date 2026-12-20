# 0051: An alert is acknowledged by a person, never by a token

## Context

Some alerts record an event that may be an attack: a changed hash, a login as the break-glass admin, a conflicting
tree head of the Go checksum database. Such an alert stays active until someone acknowledges it
([alerts and metrics](../concepts/12-alerts-and-metrics.md)). The acknowledgment ends the alert on every node, in the
admin web UI, the status endpoint, and the metrics, so the monitoring system stops calling anyone.

Alternatives considered:

- A token scope `alerts.write` and a route of the admin API. A ticket system could close an alert. A leaked token, or
  a script that closes every alert it sees, silences an attack before a person read it.
- Every holder of the scope, also the user whose own action raised the alert. The break-glass admin could then
  acknowledge its own login, and an admin their own approval of an own request, in the same session.

## Decision

Decision: an alert is acknowledged only by a logged-in security admin or admin in the admin web UI, or by the operator
of the host with a command on the local socket, never with a token and never by the principal whose own action caused
one of its events, because an acknowledgment states that a person read a possible attack, and a stolen token or account must not silence
the alert of its own use.

- No token holds `alerts.write`, as no token holds `users.write`, `tokens.write`, or `auth.write`
  ([roles](../concepts/05-roles-and-auth.md)). The admin API has no route that acknowledges an alert. It lists alerts
  with `status.read`.
- The operator acknowledges with `mirror alert ack <id>... --note <text>` on the local socket
  ([decision 0034](0034-local-socket-for-commands.md)). The audit log entry names the operating system user.
- The own-action check looks at every event folded into the alert. A principal is a user of mirror, or the operating
  system user that the audit log entry of a command names. Only an action that changes something makes its
  principal the cause: a login, a release, an approval, an exemption, a change of a setting or the policy, or a
  command. A pull, a download, and a scheduled job never do. `break-glass-login` folds nothing, so each attempt is
  checked on its own.
- Who acknowledged and the note are shown in the admin web UI and on the local socket. A token reads only that an
  alert was acknowledged and when; the audit log entry holds the name and the note for `audit.read`.
- Every acknowledgment carries a note of what the person checked, at most 1,000 bytes. One note can cover several
  alerts; each alert gets its own audit log entry `alert.acknowledge`.
- Only an alert of an event can be acknowledged. An alert of a measured state ends when the state ends; a request to
  acknowledge it is refused.
- An acknowledgment lifts nothing: a blocked version stays blocked.

## Consequences

- A ticket system cannot close an alert. It reads alerts with `status.read`, and a person acknowledges.
- An installation with one person acknowledges the alert of an action in the web UI on the host, with
  `mirror alert ack`, and the alert of a command on the host in the admin web UI: the principals differ.
- The schema of the admin API has no operation that acknowledges an alert.
- Follow-up work: `internal/auth` adds `alerts.write` to the scopes that no token may hold.

## Status

Accepted.
