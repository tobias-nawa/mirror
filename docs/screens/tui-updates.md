# Terminal UI: updates page

The version of mirror on this node, the newest release, and the check for it. Concept:
[operation on the host](../concepts/11-host-operation.md). mirror reports a new version, and a person installs it with
`mirror update` ([decision 0031](../decisions/0031-updates-are-installed-by-a-person.md), issue #105). The page has
no install key.

## A new version is out

```text
 mirror   1 Status  2 Cluster  3 Updates  4 Database  5 Certs           running
 ------------------------------------------------------------------------------
 Version                                                            ! 0.4.2 out
   running    0.4.1        since 2026-12-06
   newest     0.4.2        released 2026-12-14
   cooldown   until 2026-12-17

 Check                                                               every 24 h
   last       today 04:12
   next       tomorrow 04:12
 ------------------------------------------------------------------------------
 [mirror-1]                            c check now   1-5 page   ? help   q quit
```

## Up to date

```text
 Version                                                             up to date
   running    0.4.2        since 2026-12-18
   newest     0.4.2        released 2026-12-14
```

## The check failed

```text
 Check                                                           x check failed
 x last       2026-12-15 04:12   no answer
   next       tomorrow 04:12
```

## The check is off

`update.check = false` (`docs/use/config-reference.md`). The newest version is unknown.

```text
 Version
   running    0.4.1        since 2026-12-06
   newest     unknown

 Check                                                                      off
```

## Rows and keys

| Row or key | Value | Command |
|---|---|---|
| running | the version of this node and when it started | `mirror status` |
| newest | the newest signed release and its release date | `mirror update check` |
| cooldown | the date from which the new version is offered ([updates](../concepts/15-updates.md#cooldown)) | `mirror update check` |
| last, next | the last check with its result; the next one | `mirror update check` |
| `c` | check now; one row with a bar while it runs | `mirror update check --now` |

The versions of the other nodes are on the cluster page (`docs/screens/tui-cluster.md`).
