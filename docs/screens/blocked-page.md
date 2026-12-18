# Blocked page

Shows why one version is blocked on one mirror, until when, and what can lift the block. It is the page that the link
in a client error opens.

| Property | Value |
|---|---|
| Web UI | both, the same page: user web UI on the user port 5477, admin web UI on the admin port 4477 ([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)) |
| Roles | reader and higher (scope `packages.read`). `Ask for an exemption` needs developer or higher (scope `exemptions.request`) |
| Flow | [4. A version is blocked](../concepts/02-user-flows.md#4-a-version-is-blocked), steps 2 to 4 |
| Width | 100 columns at most |
| Rules | [order of checks and reason codes](../concepts/04-policy-model.md#reason-codes), [what the client sees](../concepts/04-policy-model.md#what-the-client-sees) |

The frame around the page is the shared layout of the web UIs, issue
[#19](https://github.com/tobias-nawa/mirror/issues/19). A `!` marks something that is wrong.
The page has no action of an admin: blocking, allow entries, and releases are on `package-detail` of the admin web UI
(issue [#20](https://github.com/tobias-nawa/mirror/issues/20)).

The client error links here when `user.public_url` is set. Without it the error has no link, and the developer finds
the page through `package-detail`. A browser that is not logged in gets `login` first and then this page.

The current time is 2026-12-18 12:00 UTC; the versions are the ones of the
[policy model examples](../concepts/04-policy-model.md#examples).

## Cooldown, developer

```text
mirror   npm-main > next 16.5.2                                                     carol  developer
----------------------------------------------------------------------------------------------------
! blocked: too new, 2 of 3 days                                                   cooldown-active

Mirror        npm-main   npm
Published     2026-12-15 18:55 UTC
Cooldown      3 days
Served from   2026-12-18 18:55 UTC   in 6 hours
Lifted by     exemption, allow entry

[Ask for an exemption...]
----------------------------------------------------------------------------------------------------
```

## Cooldown, request open

```text
! blocked: too new, 2 of 3 days                                                   cooldown-active

Mirror        npm-main   npm
Published     2026-12-15 18:55 UTC
Cooldown      3 days
Served from   2026-12-18 18:55 UTC   in 6 hours
Request       open   carol   2026-12-18 11:20 UTC                                     [Exemptions]
```

## Cooldown, reader

The same page without the request. A reader cannot ask for an exemption.

```text
mirror   npm-main > next 16.5.2                                                      dave  reader
----------------------------------------------------------------------------------------------------
! blocked: too new, 2 of 3 days                                                   cooldown-active

Mirror        npm-main   npm
Published     2026-12-15 18:55 UTC
Cooldown      3 days
Served from   2026-12-18 18:55 UTC   in 6 hours
----------------------------------------------------------------------------------------------------
```

## No publish time

```text
mirror   pypi-html > requests 2.34.2                                                carol  developer
----------------------------------------------------------------------------------------------------
! blocked: no publish time                                                   publish-time-missing

Mirror        pypi-html   PyPI
File          requests-2.34.2-py3-none-any.whl
Published     none
Served from   never
Lifted by     exemption, allow entry

[Ask for an exemption...]
----------------------------------------------------------------------------------------------------
```

## Deny entry

The reason is the text an admin wrote for the deny entry. No exemption is offered.

```text
mirror   npm-main > event-stream 3.3.6                                              carol  developer
----------------------------------------------------------------------------------------------------
! blocked: deny list                                                                    deny-list

Mirror        npm-main   npm
Reason        "GHSA-mh6f-8j2x-4483"
Since         2026-11-02 09:14 UTC
Lifted by     removal of the entry
----------------------------------------------------------------------------------------------------
```

## Reported as malware

```text
mirror   npm-main > chalk 5.6.1                                                     carol  developer
----------------------------------------------------------------------------------------------------
! blocked: reported as malware                                                            malware

Mirror        npm-main   npm
Feed entry    MAL-2025-46969
Reported      2025-09-08 17:02 UTC
Lifted by     withdrawal by the feed
----------------------------------------------------------------------------------------------------
```

The other codes look the same: a status line with the code and the reason sentence, the facts that decided, and
`Lifted by`. `hash-mismatch` shows the recorded and the received hash, `feed-unavailable` the time of the last feed
read, and `private-namespace` the namespace.

## Served

The block ended, or an exemption is in force. The page shows the current decision.

```text
mirror   npm-main > next 16.5.2                                                     carol  developer
----------------------------------------------------------------------------------------------------
served: exemption                                                                        exemption

Mirror        npm-main   npm
Exemption     until 2026-12-18 18:55 UTC   owner carol   approved by alice
Published     2026-12-15 18:55 UTC
----------------------------------------------------------------------------------------------------
```

## Errors

```text
! not found: next 99.0.0 on npm-main
! not found: mirror npm-old
! no decision: policy-unavailable
```

| Line | When |
|---|---|
| `not found: <package> <version>` | mirror has no metadata for this version: the upstream does not list it, or nobody asked for it yet. The page sends no request to the upstream |
| `not found: mirror` | no mirror has this name. A mirror that a user may not see gets the same line |
| `no decision` | the policy cannot be read; every request of the mirror is blocked with `policy-unavailable` |

## Elements

| Element | Shows | Value from | Action |
|---|---|---|---|
| Status line | `blocked` or `served`, the sentence of the reason code, and the code | the decision of the policy for the version, computed when the page is opened | `getVersion`, scope `packages.read` |
| Mirror | name and package type | the mirror | |
| File | the file, where the package type decides per file (PyPI) | the stored metadata | |
| Published | the publish time, in UTC | the stored upstream metadata | |
| Cooldown | the effective cooldown | the policy, after inheritance ([inheritance](../concepts/04-policy-model.md#inheritance)) | |
| Served from | publish time plus cooldown, and the time left | computed | |
| Lifted by | what can end the block, from the column "The decision changes when" of the reason codes | [reason codes](../concepts/04-policy-model.md#reason-codes) | |
| Reason (deny entry) | the reason an admin wrote | `policy.deny` | |
| Feed entry, Reported | the ids of the feed entries and the time of the report | the feed | |
| Request | one's own request for this version and its state | the requests of the user | `Exemptions` opens `exemptions` |
| Exemption | expiry, owner, and who approved, when an exemption serves the version | `[[exemptions]]` and the request | |
| `Ask for an exemption...` | only for developer and higher, only for `cooldown-active` and `publish-time-missing`, and only without an open request of one's own | | opens the form of `exemptions` with mirror, package, and version filled in |

- The page shows a block with the same code as the client error, the audit log, and the APIs
  ([reason codes](../concepts/04-policy-model.md#reason-codes)).
- The page never shows text from an upstream response. Package names and versions are shown as data.
