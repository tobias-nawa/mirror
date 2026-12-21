# Security

## Status

mirror is in planning. The binary only prints its version, and there is no release. There is nothing to attack yet, so
there is nothing to report as a vulnerability today. Feedback on the design is welcome: open a thread in Discussions or
an issue. This file will change as the design is built.

## Threat model

This is an outline for the planned design. The concept documents will detail each part, and this section will follow
them. Nothing here describes running code.

### Assets

| Asset | Why it matters |
|---|---|
| Cached package files | Every machine that installs from the mirror trusts them; a swapped file reaches all |
| Recorded hashes and package metadata | They decide whether a file is served; tampering defeats hash verification |
| Policy and malware block list | They hold back new versions and block known malware; weakening them removes that |
| Audit log | It records who pulled what; it must stay complete and unaltered |
| Config file and admin credentials | They control the policy and the admin port |
| The host | The mirror runs on it and reaches the network and the disk from it |

### Trust boundaries

| Boundary | Planned control | Main risk |
|---|---|---|
| Package client to repository port | Package reads only; no admin routes | A client without a token pulls too much |
| Admin to admin port | Own port, loopback by default; authenticated | A low-privilege user changes policy |
| Mirror to upstream registry | SSRF-safe client; size and time limits; hash check | Hostile metadata or archives |
| Mirror to local disk | No paths from upstream input; files stay in the cache | Path traversal; a swapped cache file |

### Attackers considered

- A malicious or compromised upstream registry.
- A malicious package author who publishes a new version or changes an existing one.
- A network client without a token that reaches the repository port.
- A low-privilege user of the mirror who tries to reach admin functions or other users' data.
- A browser attacker against the admin web UI, such as cross-site requests or a hostile page open in the same browser.
- A local user on the host.
- A supply-chain attacker against mirror itself: its dependencies, build, or release process.

### Out of scope

- A hostile administrator or an attacker who already has root on the host.
- A hostile local user who can read the files of the account that runs the mirror. Treat the host and its accounts as
  trusted; only a documented boundary is a boundary.
- Vulnerabilities in the upstream registries, in package clients, or in the packages themselves. mirror reduces the
  exposure; it does not make a package safe.
- Side channels and denial of service by a client you chose to give access to.
- Findings that need a setting the documentation marks as unsafe, or that have no reproduction.

### What counts as a vulnerability

Once there is a release, these count on a default configuration or a documented setting:

- A file served that did not match both the upstream hash and the recorded hash.
- A version served inside its cooldown period, or a blocked package served.
- Admin routes reachable on the repository port, or the admin port reachable without authentication.
- A path outside the cache directory read or written because of upstream or client input.
- A request made to an internal address through the upstream client.
- A secret in a log, an API response, an error message, or the config file.
- A cross-site or cross-origin request that changes admin state.
- Remote code execution or memory corruption from a request or an upstream response.

## Reporting a vulnerability

Report only through GitHub Private Vulnerability Reporting: open the Security tab of this repository and choose
"Report a vulnerability". Do not open a public issue. No email address is published for reports.

A report needs:

- A reproduction you ran yourself, as small as possible, on the latest release or on `main`. Reports without one are
  closed without a reply.
- A statement of whether AI tools helped. That is allowed, but you must have verified every claim yourself. Fabricated
  or unverified reports are closed without a reply, and repeated ones lead to a block.

## What happens after a report

- A first reply within 7 days.
- Coordinated disclosure: the fix and an advisory become public within 90 days by default, sooner if the fix is ready or
  the flaw is being exploited. The date is agreed with you. 90 days is a limit for disclosure, not a promise of a fix.
- The maintainer judges severity against this threat model.
- You are credited in the advisory unless you ask to stay anonymous.

This is a one-maintainer project, so these times are the commitment and nothing faster is promised.

## Verifying a release

There is no release yet. Each release will carry `SHA256SUMS` and its SSH signature `SHA256SUMS.sig`, made with the
release key ([decision 0080](docs/decisions/0080-install-scripts-check-a-signed-sha256sums.md)). The install scripts
check both before they run anything. To check by hand, put the allowed_signers line of the release key, as it is in
`scripts/install.sh`, into a file `allowed_signers`, then run:

```sh
ssh-keygen -Y verify -f allowed_signers -I mirror-release -n mirror-release -s SHA256SUMS.sig < SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
```

The signature proves that the release key signed this list, not that it is the newest release. Whoever controls a
download of `latest` can serve an older release with its valid signature. Name the version you want
(`--version vX.Y.Z` for the install scripts) to rule that out.

## Supported versions

There is no release, so there is no supported version yet. Once releases exist, only the latest release gets fixes.
