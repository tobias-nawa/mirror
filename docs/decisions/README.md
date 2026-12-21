# Decision records

A decision record states one decision, why it was made, and what follows from it. Records are durable: they are written
neutrally ("Decision: X, because Y") and are not edited to rewrite history. Contributors do not reopen a recorded
decision in a pull request; open an issue with new facts instead.

## When a record is needed

- An architecture choice.
- A new dependency (module, action, tool, vendored file, container image).
- A changed security default.

## Format

Copy [0000-template.md](0000-template.md) to the next free number and a short file name, for example
`0014-short-title.md`. Sections:

- Context: the problem and the alternatives considered.
- Decision: one sentence in the form "Decision: X, because Y", then details.
- Consequences: what gets easier, what gets harder, follow-up work.
- Status: `accepted`, or `superseded by NNNN`.

To change a decision, write a new record and mark the old one `superseded by NNNN`. Add every record to the index.

## Index

| Number | Title | Status |
|---|---|---|
| [0001](0001-go-static-binary-few-dependencies.md) | Go, one static binary, few dependencies | accepted |
| [0002](0002-server-rendered-web-ui.md) | Server-rendered web UI with Go templates and htmx | accepted |
| [0003](0003-sqlite-encrypted-store.md) | SQLite in pure Go with an encrypted database file | superseded by 0032 |
| [0004](0004-two-ports.md) | Two separate ports for packages and administration | superseded by 0015 |
| [0005](0005-default-cooldown.md) | Default cooldown of 3 days | accepted; the OCI part superseded by 0081 |
| [0006](0006-gates-in-go.md) | Gates are written in Go | accepted |
| [0007](0007-config-file-equal-to-web-ui.md) | The config file is an equal to the web UI | accepted |
| [0008](0008-teams-from-the-first-version.md) | Teams from the first version | accepted |
| [0009](0009-installer-subcommand.md) | The installer is a subcommand of the binary | accepted |
| [0010](0010-admin-api-versioning.md) | Admin API versioned in the path, with an OpenAPI schema | accepted |
| [0011](0011-local-cache-and-safety-rules.md) | Local cache with limits and fixed safety rules | accepted |
| [0012](0012-release-order-and-signing.md) | Releases after local operation, signed offline | accepted |
| [0013](0013-pinned-development-tools.md) | Development tools run from pinned Go modules | accepted |
| [0014](0014-mit-license.md) | MIT license, not a copyleft license | accepted |
| [0015](0015-three-ports.md) | Three ports for packages, users, and administration | accepted |
| [0016](0016-tls-off-loopback.md) | A port off loopback needs TLS | superseded by 0018 |
| [0017](0017-operators-set-their-policy.md) | Strict defaults, and the operator sets the policy | accepted |
| [0018](0018-tls-default-off-loopback.md) | TLS off loopback is the default, and the operator can turn it off | superseded by 0019 |
| [0019](0019-tls-on-by-default.md) | TLS is on by default, with a certificate authority of mirror's own | accepted |
| [0020](0020-config-file-format.md) | The config file is a strict subset of TOML, read by our own parser | accepted |
| [0021](0021-archives-read-in-memory.md) | Archives are read in memory with limits, never extracted or executed | accepted |
| [0022](0022-port-numbers.md) | The ports are 6477, 6478, and 7377 | superseded by 0038 |
| [0023](0023-oidc-own-implementation.md) | The OIDC login is our own code on the standard library | accepted |
| [0024](0024-argon2id-password-hash.md) | Passwords are hashed with Argon2id | accepted |
| [0025](0025-windows-acl-with-x-sys.md) | File permissions on Windows are set and read with golang.org/x/sys | accepted |
| [0026](0026-encrypt-blobs-from-private-upstreams.md) | Files from upstreams with credentials are stored encrypted | accepted |
| [0027](0027-audit-log-in-the-database.md) | The audit log is a table in the database | accepted |
| [0028](0028-web-ui-languages.md) | The web UIs are in English and German, from XLIFF files inside the binary | accepted; the consequence on new languages is replaced by 0068 |
| [0029](0029-settings-that-open-a-strict-default.md) | Which strict defaults have a setting | accepted |
| [0030](0030-migrations-at-start-after-a-backup.md) | Database migrations run at start, forward only, after a backup | accepted |
| [0031](0031-updates-are-installed-by-a-person.md) | mirror reports a new version, and a person installs it | accepted |
| [0032](0032-built-in-database-only.md) | The built-in database is the only database | accepted |
| [0033](0033-cluster-with-a-quorum-and-own-consensus-code.md) | Cluster mode uses a quorum, with consensus code of our own | accepted |
| [0034](0034-local-socket-for-commands.md) | Commands and the terminal UI reach the running mirror through a local socket | accepted |
| [0035](0035-terminal-ui-with-own-code.md) | A terminal UI from the first version, in our own code on golang.org/x/term | accepted |
| [0036](0036-mirror-assigns-the-kinds-of-nodes.md) | mirror assigns the kinds of nodes from the number of nodes | accepted |
| [0037](0037-a-node-serves-only-with-a-fresh-confirmation.md) | A node answers package requests only with a fresh confirmation of the leader | accepted; the value 0 and the bounds of the age are replaced by 0058 |
| [0038](0038-port-numbers-by-first-digit.md) | Five default ports that end in 477 | accepted |
| [0039](0039-alerts-through-a-status-endpoint-and-metrics.md) | Alerts reach the operator through a status endpoint and a metrics port | accepted |
| [0040](0040-clients-reach-a-cluster-through-a-load-balancer.md) | Clients reach a cluster through the operator's load balancer, or through one failover address | accepted |
| [0041](0041-sqlite-driver.md) | The database driver is modernc.org/sqlite with its vfs/xts package | accepted |
| [0042](0042-go-checksum-database.md) | mirror checks every Go module against the checksum database, and the go command checks it too | accepted |
| [0043](0043-publish-time-pinned-at-first-sight.md) | The first publish time mirror sees for a version is kept for good | accepted |
| [0044](0044-dependencies-outside-the-registry.md) | A version with a dependency from outside the registry is blocked by default | accepted |
| [0045](0045-file-hosts-of-an-upstream.md) | mirror fetches a file only from the upstream and its known file hosts | accepted |
| [0046](0046-malware-feed-archive-on-disk.md) | The malware feed reads its export archive from a private temp file | accepted |
| [0047](0047-local-socket-names-the-caller-from-the-kernel.md) | The local socket learns the caller from the kernel, and on Windows it is a named pipe | accepted |
| [0048](0048-scheduled-backups-of-the-database.md) | mirror backs up its database on a schedule, by default once a day | accepted |
| [0051](0051-alerts-are-acknowledged-by-a-person.md) | An alert is acknowledged by a person, never by a token | accepted |
| [0052](0052-mirror-sends-no-alert-itself.md) | mirror sends no alert itself | accepted |
| [0053](0053-metric-labels-from-fixed-sets.md) | Metric labels take their values only from sets the code fixes | accepted |
| [0055](0055-node-keys-joins-and-the-ca-key.md) | Nodes are known by a pinned key after an approved join, and the CA key lives on the voting nodes | accepted |
| [0056](0056-agreed-settings-from-the-files-of-several-nodes.md) | In a cluster, a reload proposes the agreed settings of a node's file, and a start does not | accepted |
| [0057](0057-audit-log-copied-to-the-voting-nodes.md) | The audit log entries of every node are copied to the voting nodes | accepted |
| [0058](0058-bounds-of-the-serving-rule.md) | The serving rule has fixed bounds for the confirmation age, the leader's wait, and the clocks | accepted |
| [0059](0059-cluster-version-raised-by-a-person.md) | A release runs with its cluster version and the one before, and a person raises it | accepted |
| [0060](0060-model-check-with-tla-tools.md) | The design of cluster mode is model checked with the TLA+ tools | accepted |
| [0061](0061-logins-and-sessions-in-a-cluster.md) | In a cluster, the leader counts failed logins, and nodes share the last use of sessions | accepted |
| [0062](0062-failed-voting-node-replaced-by-a-person.md) | A person gives the vote of a failed voting node to a standby | accepted |
| [0063](0063-the-api-reads-users-and-tokens-and-changes-neither.md) | The API reads users and tokens and changes neither | accepted |
| [0064](0064-settings-read-scope.md) | Settings and list entries are read with the scope settings.read | accepted |
| [0065](0065-problem-types-under-the-repository-address.md) | Problem types are URIs under the address of the repository | accepted |
| [0066](0066-schema-read-by-own-yaml-subset-reader.md) | The tests read the API schema with our own reader for a strict YAML subset | accepted |
| [0067](0067-language-choice-in-the-user-record.md) | A user's language choice is a field of the user record | accepted |
| [0068](0068-each-language-is-a-row-of-code.md) | Each language of the UIs is a row of code and one translation file | accepted |
| [0069](0069-shared-http-package-for-both-apis.md) | One shared package holds the HTTP code of the user API and the admin API | accepted |
| [0070](0070-common-password-list-from-seclists.md) | The list of common and leaked passwords comes from SecLists, cut to 15 to 128 characters | accepted |
| [0071](0071-exemption-max-lifetime.md) | An exemption lives at most 30 days, and never past the end of the cooldown it lifts | accepted |
| [0072](0072-chunk-format-of-encrypted-blobs.md) | Encrypted blobs are chunks of 64 KiB, sealed with AES-256-GCM under a key per file | accepted |
| [0073](0073-ca-limited-to-the-names-it-serves.md) | The CA of mirror may sign only for the names it was created for | accepted |
| [0074](0074-htmx-2-0-11-vendored.md) | The web UIs ship htmx 2.0.11 as one vendored file, pinned by SHA-256 | accepted |
| [0075](0075-api-mirrors-are-settings-checked-as-the-file.md) | A mirror added through the admin API is stored as settings and checked as a mirror of the config file | accepted |
| [0076](0076-feed-max-age-bound.md) | `feed.max_age` is at most 30 days, and a longer value counts as relaxing the policy | accepted |
| [0078](0078-service-setup-per-system.md) | The installer sets mirror up with the service manager of each system and one writable folder | accepted |
| [0079](0079-oci-mirrors-under-v2.md) | An OCI mirror is the first path segment after /v2/ on the repository port | accepted |
| [0080](0080-install-scripts-check-a-signed-sha256sums.md) | The install scripts check a signed SHA256SUMS with ssh-keygen | accepted |
| [0081](0081-oci-tag-moves-wait-for-the-cooldown.md) | A moved OCI tag serves its recorded digest for the length of the cooldown | accepted |
| [0082](0082-rpm-repositories.md) | An RPM mirror serves the tree below its upstream and checks each package against its repository | accepted |
| [0083](0083-one-signed-manifest-and-an-online-timestamp.md) | One release manifest signed offline, and a timestamp signed online | accepted |
| [0085](0085-leaf-packages-above-the-core.md) | Leaf packages above the core make room in cmd/mirror and internal/service | accepted |

## Open decisions

These have no record yet. Each gets an issue with the label `decision-needed` and a record when decided.

- Hugging Face models as a package type.
