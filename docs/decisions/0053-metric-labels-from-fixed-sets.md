# 0053: Metric labels take their values only from sets the code fixes

## Context

[Decision 0039](0039-alerts-through-a-status-endpoint-and-metrics.md) rules that no metric names a package, a user, a
token, or a client address. A mirror name and a node name are none of these, but a person chose them, and they can
name an internal project or host, such as `npm-project-x`. A metrics store is read by more people than the admin web
UI, through dashboards and shared queries, and keeps its data for months. Each label value also adds series: with 50
mirrors, a mirror label on the upstream and cache families adds about 450 series, on every family with a package type
about 750 more for the histograms alone.

Alternatives considered:

- A mirror label on every family with a package type: the most detail, and the series count grows with the config.
- A mirror label on the upstream requests and the cache size only: shows which upstream fails.
- No name a person chose: the metrics show which package type fails, and the status endpoint names the mirror.

## Decision

Decision: every label value of a metric comes from a set that the code of mirror fixes, and no name that a person
chose, such as a mirror, a node, or a package, is a label value, because a metrics store reaches more readers than the
admin port and keeps what it stores, and a fixed set bounds the series of every installation.

- The families with a package type are labeled by the type.
- The cluster round trip is one value per node, the highest median to any other voting node.
- The status endpoint and the admin web UI name the mirror, the node, and the package of an alert, behind
  `status.read` or a login.

## Consequences

- An alert in the monitoring system says which kind of condition holds and on which instance; the person on call
  opens the status endpoint or the dashboard to see which mirror.
- A test builds every series a node with every package type can expose and fails above 2,000.
- The metrics port needs no rule for names that change: a renamed mirror does not split a series.

## Status

Accepted.
