# 0076: `feed.max_age` is at most 30 days, and a longer value counts as relaxing the policy

## Context

`feed.max_age` bounds how old the feed data may be before every version is blocked
([security defaults](../concepts/03-security-defaults.md#defaults)). The default is 24 hours. The config reference
set no upper bound, so a value of years turned the check off in practice: a feed that stopped updating would still
count as current. The admin API can change the key ([08-api](../concepts/08-api.md)), and a change that lets more
through needs a reason there, but only the keys of the `policy` tables had that rule.

## Decision

Decision: `feed.max_age` takes `"1m"` to `"30d"`, in the config file and through the admin API. A change through
`updateSettings` that makes it longer counts as relaxing the policy and needs `policy.reason` in the same request,
because a longer age serves versions on feed data that may miss a report. A shorter value needs no reason.

## Consequences

- A config file with a longer value stops the start with a finding that names the bound.
- The audit log entry of a longer value holds the reason.
- An outage of the feed of more than 30 days blocks every version, whatever the setting.

## Status

Accepted.
