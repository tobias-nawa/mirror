# Incidents

Supply-chain incidents since 2024, how each got in, and which control of a mirror would have stopped it. "Cooldown"
means the default of 3 days ([status words](README.md#how-to-read-the-status-column)).

| When | Incident | How it got in | How long, how large | Control | Status and source |
|---|---|---|---|---|---|
| 2024-03 | xz | a maintainer put a backdoor into the release tarballs of 5.6.0 and 5.6.1 | weeks (unverified) | none at a mirror: the release was signed by its maintainer and no feed knew it | confirmed, [oss-security](https://www.openwall.com/lists/oss-security/2024/03/29/4), [tukaani.org](https://tukaani.org/xz-backdoor/) |
| 2024-12 | ultralytics (PyPI) | poisoned GitHub Actions cache, then an API token that was not revoked | four versions | cooldown; provenance check | confirmed, [PyPI blog](https://blog.pypi.org/posts/2024-12-11-ultralytics-attack-analysis/) |
| 2025-03 | tj-actions/changed-files | existing version tags were pointed at a malicious commit | CVE-2025-30066 | hash record for a tag; pinning by commit SHA | confirmed, [Unit 42](https://unit42.paloaltonetworks.com/github-actions-supply-chain-attack/), [CISA](https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-github-action-cve-2025-30066) |
| 2025-08 | s1ngularity (Nx, npm) | publish token stolen through a GitHub Actions injection; post-install script | about 4 hours | cooldown; install-script block | confirmed, [Nx postmortem](https://nx.dev/blog/s1ngularity-postmortem) |
| 2025-09 | chalk, debug (npm) | maintainer account taken over by social engineering | about 2 hours | cooldown | confirmed, [Wiz](https://wiz.io/blog/widespread-npm-supply-chain-attack-breaking-down-impact-scope-across-debug-chalk), [Eye Security](https://labs.eye.security/cooldown-or-compromise-the-three-day-rule-for-npm-and-pypi/) |
| 2025-09 | Shai-Hulud, first wave (npm) | self-spreading worm | over 500 packages | cooldown; malware feed | confirmed, [CISA](https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem); the install hook is unverified |
| 2025-11 | Shai-Hulud, second wave (npm) | worm through a `preinstall` script | 796 packages | cooldown; install-script block; malware feed | confirmed, [Datadog](https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/) |
| 2026-03 | axios (npm) | hijacked maintainer account; the new versions added a malicious dependency with a `postinstall` hook | about 3 hours | cooldown, which also covers the added dependency because all packages come through the mirror | confirmed, [Snyk](https://snyk.io/blog/axios-npm-package-compromised-supply-chain-attack-delivers-cross-platform/) |
| 2026-04 | Lightning | backdoored versions 2.6.2 and 2.6.3 | found by automated scanning within about 18 minutes | cooldown | confirmed, [Eye Security](https://labs.eye.security/cooldown-or-compromise-the-three-day-rule-for-npm-and-pypi/); registry and way in are unverified |
| 2026-05 | durabletask | three backdoored versions | window of a little over half an hour | cooldown | confirmed, same source; registry and way in are unverified |
| 2026-05 | TanStack, "Mini Shai-Hulud" (npm, PyPI) | three GitHub Actions weaknesses in a row; the releases carried valid provenance | 169 npm package names and 2 PyPI packages | cooldown; malware feed. A provenance check would have passed | confirmed, [Orca](https://orca.security/resources/blog/tanstack-npm-supply-chain-worm/), [TuxCare](https://tuxcare.com/blog/npm-supply-chain-attacks/) |
| 2026-06 | node-gyp, "Miasma" (npm, RubyGems) | worm; code ran at install time through `binding.gyp`, not through a lifecycle script | 57 packages | cooldown; malware feed. An install-script block would not have stopped it | confirmed, [Snyk](https://snyk.io/blog/node-gyp-supply-chain-compromise-self-propagating-npm-worm-binding-gyp/) |
| 2026-06 | Mastra (npm) | maintainer account taken over; a typosquat of `dayjs`, published clean one day earlier, was added as a dependency | over 140 packages | cooldown; typosquat signal | confirmed, [Microsoft](https://microsoft.com/en-us/security/blog/2026/06/17/postinstall-payload-inside-mastra-npm-supply-chain-compromise) |
| 2026-08 | ChainDrop (npm) | worm through a `preinstall` hook | more than 400 packages | cooldown; install-script block; malware feed checked against the cache | confirmed, [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/08/04/chaindrop-supply-chain-compromise-anatomy-self-propagating-worm/), [Elastic](https://www.elastic.co/security-labs/threat-command/shai-hulud-chaindrop-npm-supply-chain) |

## What the list shows

- Most hijacked releases were live for hours. A cooldown of a day or more keeps them from ever reaching a client
  of the mirror.
- A cooldown does nothing against a release that stays unnoticed for longer than the cooldown (xz) or against a
  package that is malicious from its first version. The second case needs the malware feed, checked against the
  cache again when the feed changes.
- No single extra control is enough. Valid provenance did not stop TanStack, and blocking lifecycle scripts would
  not have stopped node-gyp/Miasma.
- The Mastra typosquat was published one day before it was used. With a cooldown on every package, the dependency
  itself is still held back when the hijacked release asks for it.
- A tag is not a version. Tags that can be moved need a hash record, as with tj-actions.

The "Control" column is our reading of each incident and is unverified.
