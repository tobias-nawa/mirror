# 0052: mirror sends no alert itself

## Context

[Decision 0039](0039-alerts-through-a-status-endpoint-and-metrics.md) lets a monitoring system read alerts from the
status endpoint and the metrics port, and leaves sending alerts by web hook or mail for later.

A sender would need:

- An outbound connection to a receiver the operator names, through the SSRF-safe client, often to a private address.
- A stored secret: a signing key for a web hook, a password for an SMTP server.
- A queue with retries and a limit, and an alert for a failed delivery that may itself not arrive.
- A payload that carries mirror names, package names, and versions out of the host.

Alternatives considered:

- A signed web hook, with mail left to the receiver of the hook.
- Mail through an SMTP server with STARTTLS.
- No sender: a monitoring system or a small forwarder reads the status endpoint.

## Decision

Decision: mirror sends no alert by web hook, mail, or any other channel, and every alert leaves mirror only when a
monitoring system or a forwarder reads it from the status endpoint or the metrics port, because a sender adds an
outbound connection that carries internal names, a stored secret, and a delivery that can fail unseen, while the two
readers already reach every monitoring system.

## Consequences

- A team without a monitoring system runs a forwarder that reads `GET /api/v1/status` with a token with the scope
  `status.read` and sends what it finds by its own channel.
- mirror has no alert for a failed delivery, no receiver setting, and no secret for a receiver.
- A channel later needs a record that supersedes this one.

## Status

Accepted.
