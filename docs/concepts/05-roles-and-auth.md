# Roles and authentication

Who may do what in mirror, and how people and machines prove who they are.

Planned design: none of this is built yet. Which numbers are settings is in
[Settings and fixed values](#settings-and-fixed-values).

## Principals

| Principal | Port | Proves identity with | Rights come from |
|---|---|---|---|
| Package client (developer machine, CI job) | repository port | pull token | the scope `pull`, read only |
| User in the user web UI | user port | session cookie of the user port, after a local or OIDC login | the user's role, as far as the user port has routes |
| Security admin or admin in the admin web UI | admin port | session cookie of the admin port, after a login on that port | the user's role |
| Script on the user API or the admin API | user port, admin port | API token | the token's scopes |
| Break-glass admin | admin port | break-glass secret | the role admin |
| Monitoring system | metrics port, off by default | API token | the scope `metrics.read` |
| Operator on the host | none: the command line and the terminal UI, through the local socket | operating system account that may open the folder of the socket | the folder rights; see below |

- The user port offers what a reader or a developer may do; the admin port offers everything, including that
  ([decision 0015](../decisions/0015-three-ports.md)). The admin port refuses the login of a reader or a developer.
- A request without a valid credential gets `401` on every port. The exceptions are the login pages, the bare
  `/livez` and `/readyz` of the repository port and the user port
  ([decision 0040](../decisions/0040-clients-reach-a-cluster-through-a-load-balancer.md)), the CA certificate
  (`getCaCertificate`: public, because a client needs it before it has a token; `docs/concepts/08-api.md`), and a
  mirror with
  `mirrors.<name>.pull_without_token`; the audit log then names the address in place of a token
  ([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)). The user port and the admin port have
  no such setting.
- On a page of the user web UI or the admin web UI, a `GET` or `HEAD` without a valid session goes to the login page
  of that port with `303`. Every other method gets `401`, so a form sent after the end of a session never looks like
  a success.
- Each credential works in one place only. A pull token is refused on every port but the repository port. An API
  token is refused on the repository port and on web UI routes, and on the metrics port without `metrics.read`. A
  session cookie is refused on API routes, on the metrics port, and on the other port. A token stolen from a CI job
  therefore never reaches a route that changes settings.
- An operator of the host acts through the local socket
  ([decision 0034](../decisions/0034-local-socket-for-commands.md)). The socket carries the same calls as the admin
  API, and also what no token can do: users, tokens, login settings, the first admin. No role is checked: whoever
  may open the socket, the service user and the members of one named group, is trusted like the host. The audit log
  entry names the operating system account of the caller, which the kernel reports
  ([decision 0047](../decisions/0047-local-socket-names-the-caller-from-the-kernel.md)). Operation on the host is defined
  in [operation on the host](11-host-operation.md).
- A single node is a cluster of one. With several nodes, "from the next request" and "at once" on this page hold on
  each node once it applied the change. That bound, the failed logins that the leader counts, and the last uses of
  sessions that the nodes share are defined in [cluster mode](10-cluster-mode.md#how-clients-reach-the-cluster).

## Roles and permissions

A user has exactly one role. The roles are ordered: each role includes everything the role before it may do. Files
and commands write the roles as `reader`, `developer`, `security-admin`, and `admin`. A scope is one permission
carried by a token; the scope names are the names in the second column. The column "Port" says where the action has
a route. A security admin or admin who logs in on the user port gets only what the user port offers.

| Action | Scope | Port | reader | developer | security admin | admin |
|---|---|---|---|---|---|---|
| See mirrors, packages, versions, and each decision with its reason (why a version is blocked); open the client setup page | `packages.read` | user, admin | yes | yes | yes | yes |
| Change one's own password; choose one's own language; end one's own sessions; create, rotate, and revoke one's own tokens | none | user, admin | yes | yes | yes | yes |
| Pull packages, with a pull token of one's own | `pull` | repository | - | yes | yes | yes |
| Ask for an exemption; see and withdraw one's own requests | `exemptions.request` | user, admin | - | yes | yes | yes |
| Approve or reject a request of another user, with an expiry; revoke an exemption | `exemptions.approve` | admin | - | - | yes | yes |
| Block a package or a version: add or remove a deny entry, from any page and at any level | `packages.block` | admin | - | - | yes | yes |
| Release one exact version that the feed reports as malware, with an owner, a reason, and an expiry date; only with `policy.allow_malware_release`, and each release raises an alert. The file is fetched again and never comes out of quarantine (`docs/concepts/09-storage-and-cache.md`) | `packages.release` | admin | - | - | yes | yes |
| Change policy and security defaults: cooldown, allow entries, private namespaces, dry run | `policy.write` | admin | - | - | yes | yes |
| Acknowledge an alert of an event, with a note, in the admin web UI; never an alert of an own action, and never with a token ([decision 0051](../decisions/0051-alerts-are-acknowledged-by-a-person.md)) | `alerts.write` | admin | - | - | yes | yes |
| Read the audit log (who pulled what, who changed what) | `audit.read` | admin | - | - | yes | yes |
| Read detailed health and the status endpoint with the active alerts | `status.read` | admin | - | - | yes | yes |
| Read every setting and every list entry: policy, deny and allow entries, private namespaces, exemptions, releases, pins; a secret only as its reference ([decision 0064](../decisions/0064-settings-read-scope.md)) | `settings.read` | admin | - | - | yes | yes |
| Read metrics, with a token only ([decision 0039](../decisions/0039-alerts-through-a-status-endpoint-and-metrics.md)) | `metrics.read` | metrics | - | - | yes | yes |
| Download a quarantined file for analysis; delete it | `quarantine.read`, `quarantine.write` | admin | - | - | yes | yes |
| Manage mirrors: add, change, remove, set upstream credentials | `mirrors.write` | admin | - | - | - | yes |
| Change cache settings; pin and evict | `cache.write` | admin | - | - | - | yes |
| Manage users and their roles; end the sessions of another user | `users.write` | admin | - | - | - | yes |
| Manage machine tokens; list and revoke the tokens of other users, never rotate them | `tokens.write` | admin | - | - | - | yes |
| Change login settings: local accounts, OIDC, break-glass admin | `auth.write` | admin | - | - | - | yes |
| List users with their role and state, never a password ([decision 0063](../decisions/0063-the-api-reads-users-and-tokens-and-changes-neither.md)) | `users.read` | admin | - | - | - | yes |
| List the tokens of every user and the machine tokens, never a value ([decision 0063](../decisions/0063-the-api-reads-users-and-tokens-and-changes-neither.md)) | `tokens.read` | admin | - | - | - | yes |

Where least privilege (LP) and separation of duties (SoD) apply:

| Rule | Kind | What it prevents |
|---|---|---|
| The reader changes nothing, has no pull token, and does not see the audit log | LP | a read-only account learns who pulled what |
| The developer can ask for an exemption but cannot grant one | LP | a developer account lets a new version through |
| The security admin decides about packages and quarantined files but cannot create users, tokens, or mirrors | LP | a taken-over account makes a second account to hide behind |
| No token holds `users.write`, `tokens.write`, `auth.write`, or `alerts.write`; they need a logged-in person or the command line on the host. Other users and the sessions of a person are managed in the admin web UI only | LP | a leaked token creates a user, makes another token, ends or takes over sessions, changes how people log in, or silences the alert of an attack |
| A request for an exemption is never approved by the user who made it, whatever the role. The setting `policy.approve_own_request`, off by default, lets a security admin or admin approve their own request; each such approval raises an alert ([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)) | SoD | one taken-over or hurried account lets a new version through alone. An installation with one person has no second approver; there the alert is the control that remains |
| An exemption granted without a request is an own approval of the user who grants it: allowed only with `policy.approve_own_request`, with its alert, and written to the audit log as an own approval | SoD | the grant form becomes a way around the rule above |
| Every deny entry needs `packages.block`, every allow entry `policy.write` | LP | a token adds through one route an entry that it cannot add through another; blocking stays quick, letting a version through stays harder |
| An admin rotates machine tokens only; the token of a person can be revoked by an admin, never rotated | LP | a rotation shows the new secret to the person who rotates it, so an admin would hold the credential of another person |
| No user changes their own role or enables their own disabled account | SoD | an account raises its own rights |
| The last enabled admin cannot be removed, disabled, or given a lower role. The one exception is the role that an OIDC login sets from the groups at the provider, see [the user of an OIDC login](#the-user-of-an-oidc-login) | | an installation locks itself out |
| No role can change or delete an audit log entry | SoD | an admin, who may do everything else, hides what was done |
| Blocking needs one person and no request | | a block that waits for a second person during an incident |

## Tokens

| Kind | Port | Scopes | Belongs to | Created by |
|---|---|---|---|---|
| Personal pull token | repository port | `pull`, for all mirrors or for named mirrors | a user | that user (developer or higher) |
| Machine pull token | repository port | `pull`, for all mirrors or for named mirrors | nobody; it has a name such as `ci-runner-1` | an admin, or the command line |
| Personal API token | user API, admin API | a subset of what the owner's role may do, without `users.write`, `tokens.write`, `auth.write`, and `alerts.write` | a user | that user; with any scope other than `packages.read` and `exemptions.request`, on the admin port only |
| Machine API token | user API, admin API, metrics port | any scopes except `exemptions.approve`, `packages.release`, `users.write`, `tokens.write`, `auth.write`, and `alerts.write` | nobody; it has a name such as `siem-export` | an admin, or the command line |

- A personal token never does more than its owner may do at that moment, and stops working when the owner is disabled.
  Disabling a user revokes every token of the user and ends the user's sessions; enabling the user again restores
  none of them, so a token that leaked with the account stays dead.
- A user whose password an admin set creates and rotates no token until the user has changed that password.
- The mirrors of a pull token are fixed when it is created. Removing a mirror removes it from every pull token. A
  pull token limited to that mirror alone is revoked in the same transaction, with a `token.revoke` entry that names
  the mirror, so it never becomes a token for all mirrors; the database refuses to remove the last mirror of a token
  that still works.
- The scopes decide what an API token does, on both APIs. The user API has routes only for `packages.read` and
  `exemptions.request`, so any other scope does nothing there. On the admin API a token does what its scopes say and
  no more: a token with only those two scopes gets only those two things, also on the admin port.
- An approval and a release are a person's decision, so a machine token can do neither. A request made with a
  machine token counts as a request of that token: the audit log names the actor `token:<id>`, and the token does
  what its scopes allow and no more. The request belongs to the user who created the token or last rotated it.
  Each user who created or rotated the token, at any step of its rotations, held its secret, so none of them can
  approve the request while `policy.approve_own_request` is off. The token itself sees and withdraws only the
  requests it made, not those of its user or of the user's other tokens. A token created on the command line
  belongs to no user and cannot ask. Its creator is recorded with the token (`created_by`, such as `user:<id>` or
  `local:<name>`) but lends it no rights: a token created by an admin who is later disabled keeps working until it
  is revoked or expires.

| Property | Rule | Reason |
|---|---|---|
| Format | `mirror_pull_<id>_<secret>` or `mirror_api_<id>_<secret>`; the secret is 256 random bits from `crypto/rand` | a secret scanner finds a leaked token by its prefix; the id names the token in logs without revealing it |
| Shown | once, when it is created; never again in a web UI, an API, the command line, or a log | a later reader of a screen or a log gets nothing usable |
| Stored | id, name, scopes, owner, expiry, and only the SHA-256 hash of the secret, compared in constant time. The last use is not part of the token record: it is state of the node that saw the request (`docs/concepts/06-architecture.md`) | a copied database holds no usable token. A fast hash is enough for a random secret of this length ([OWASP session management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)); a slow hash would cost CPU on every package request |
| Sent | in the `Authorization` header, as a bearer token or as the password of HTTP Basic authentication; never as a query parameter. With Basic the user name is not checked; client snippets write `token`. The repository port also accepts a header that holds the token alone, when the value has the token format above | addresses with their query end up in logs and proxies; some package clients only know Basic, and cargo sends the token as the whole header value |
| Expiry | every token expires: after 90 days unless a lifetime is given (`auth.token_expiry`), after 365 days at most (`auth.token_max_expiry`). An alert comes 14 days before a machine token expires | a forgotten token stops working by itself; an expired token fails closed and stops the builds that use it |
| Rotation | by the owner, or by an admin for a machine token; creates a successor with the same name, scopes, and owner; the old token works for 24 more hours (`auth.token_rotation_overlap`, 7 days at most), then it is revoked | a pipeline changes its secret without a failed build |
| Revocation | by the owner or an admin; in effect from the next request. It also revokes the tokens before it that still work in the overlap of their rotation. Expired and revoked tokens stay in the list with their id | a leak is closed without a restart, and a later use shows up in the audit log under the right name |

What a leaked token can do at most, until it is revoked or expires (every use is in the audit log with its id):

| Leaked | Can | Cannot |
|---|---|---|
| Pull token | download every version its mirrors serve, including packages from upstreams that need credentials (limit such a token to named mirrors); make mirror fetch and cache more of them | change anything, get a blocked version, read the audit log, use the user port or the admin port |
| API token | what its scopes say; for a personal token no more than the owner's role | create users or tokens, change login settings, approve a request of its own owner |

## First start

With no user in the database, the admin port serves only the setup wizard, and no other port has it or a login. The
wizard asks for the setup code. Without it, another account on the same host could reach the loopback port first and
make itself admin. Without the admin web UI, the command line creates the first admin, a local account.

| Setup code | Rule |
|---|---|
| Value | 128 random bits from `crypto/rand` |
| File | `setup-code` in the folder of the database, mode 0600, written at a start without users |
| Lifetime | deleted when setup ends: at `Finish` of the wizard, or when the command line creates the first admin. The code works once |
| Wrong code | the next try waits as after a failed login ([local accounts](#local-accounts)) |
| Port | the admin port only |

The wizard and every login run over TLS by default, with a certificate from the CA that mirror creates at the first
start ([decision 0019](../decisions/0019-tls-on-by-default.md)). The browser does not know that CA and warns once. The
admin compares the fingerprint of the CA certificate in that warning with the one mirror shows at the start, then
trusts the CA certificate. Otherwise someone on the network path could show a login page of their own.

## Local accounts

Password rules. NIST means [SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html), sections 3.1.1.2 and 3.2.2.

| Rule | Value | Source or reason |
|---|---|---|
| Length | at least 15 characters (`auth.password_min_length`); up to 128 are accepted and none are cut off | NIST: 15 when the password is the only factor; accept at least 64; verify the whole password |
| Characters | every printing ASCII character, the space, and Unicode; one code point counts as one character; no rules such as "one digit, one symbol"; no hints or security questions; paste and password managers work | NIST |
| Blocklist | the whole password is compared with a list of common and leaked passwords built into the binary, and with the user name, both ignoring case (Go `strings.ToLower`). The list holds 121,871 entries of 15 to 128 characters ([decision 0070](../decisions/0070-common-password-list-from-seclists.md)) | NIST |
| Change | never on a schedule; forced when an admin marks the password as compromised; a change ends all sessions of the user | NIST |
| Failed logins | after 5 failures in a row for one account, the wait before the next try doubles from 30 seconds up to 1 hour; after 100 in a row the password is disabled until an admin sets a new one. A wrong current password when users change their own password counts toward the same series. A wrong user name gets the same answer and the same wait, so the login does not reveal which accounts exist: names that are no account share a fixed table of 65536 series, picked by a keyed hash of the name with a key that is random at each start, so two names may share a series, which only makes the wait stricter, and no series is ever dropped. The limit: an attacker who puts every series of the table into a wait, with many addresses and many tries, can then tell the name of an account from other names, because an account keeps a series of its own. The address lockout and the `login.fail` entries in the audit log make that slow and visible. During a wait, only the first refused try writes `login.fail`; when the wait is over, one entry counts the refused tries | NIST: at most 100 in a row; a growing wait "30 seconds up to an hour" is its example |
| Second factor | none for local accounts in the first version, which is why the minimum is 15; a team that needs one uses OIDC | |
| Forgotten password | an admin, or the command line, sets a one-time password that has to be changed at the next login; mirror sends no reset mail | a reset link is one more way in |
| Unicode normalization | none: the UTF-8 bytes are compared. NIST recommends NFC; the Go standard library has no normalization | a password with non-ASCII characters can fail when typed on another device |
| Hash algorithm | Argon2id with at least 19 MiB of memory, 2 iterations, and 1 thread ([decision 0024](../decisions/0024-argon2id-password-hash.md); the minimum of [OWASP password storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)). The stored value names the algorithm, its values, and its salt; one random salt of 16 bytes per password (NIST: at least 32 bits) | every guess needs that memory, so guessing in parallel on a stolen database is expensive. After a change of the values, a password is hashed again at the user's next successful login |
| Hash at rest | encrypted per field, like every secret in the database ([decision 0032](../decisions/0032-built-in-database-only.md)) | the keyed step with a separately stored key that NIST recommends: a copied database alone cannot be attacked offline |

## OIDC login

mirror is a client of one OpenID Connect provider, with its own code on the standard library
([decision 0023](../decisions/0023-oidc-own-implementation.md)). It uses only the authorization code flow
([OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), section 3.1), always with PKCE
and the method `S256` ([RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)), `state`, and `nonce`.

1. The user picks the OIDC login. mirror makes a `state`, a `nonce`, and a PKCE `code_verifier` (32 random bytes),
   keeps them on the server under a login cookie that lives 10 minutes, and sends the browser to the provider with
   `response_type=code`, `scope=openid`, and the `S256` challenge.
2. The provider logs the user in and sends the browser back to the fixed callback address of the port where the
   login started.
3. mirror compares `state`. When the provider's discovery document has
   `authorization_response_iss_parameter_supported`, the response must carry an `iss` parameter that equals the
   issuer, or the login ends ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207), section 2.4). A response from
   another provider mixed into this login is refused that way.
4. mirror trades the code for an ID token at the provider's token endpoint, with the `code_verifier` and, when it
   has one, its client secret. A code that was stolen on the way is useless without the verifier.
5. mirror checks the signature of the ID token and does every check of Core section 3.1.3.7: issuer, audience,
   expiry, and `nonce`. A failed check ends the login.
6. mirror finds or creates the user, works out the role from the claims, and starts a session on that port. The
   answer is a page that sends the browser on to the page the login started from: the session cookie is
   `SameSite=Strict`, and a browser does not send it on a redirect that follows the way back from the provider.
   For the same reason the new session does not end a session that the browser held before: its cookie does not
   come with the way back. That session ends with its idle timeout or its lifetime.

The login button posts to `/login/oidc`; the callback address is `/login/oidc/callback` under the public address of
the port. The start answers with a page that sends the browser on to the provider, not with a redirect: a browser
may apply the `form-action 'self'` of the [content security policy](06-architecture.md) to a redirect that follows
a form.

| Setting | Rule |
|---|---|
| Issuer (`oidc.issuer`) | an `https` address; the `issuer` in the provider's discovery document has to be identical to it ([Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html), section 4.3) |
| Client secret (`oidc.client_secret`) | optional. With one, it is a reference in the config file ([decision 0007](../decisions/0007-config-file-equal-to-web-ui.md)) or an encrypted field in the database. A client without a secret works too; PKCE then is what ties the code to this login ([RFC 9700](https://www.rfc-editor.org/rfc/rfc9700), section 2.1.1) |
| Signature algorithms | a fixed list in the code: `RS256`, which every provider has to offer (Discovery, section 3), and `ES256`. A token with another algorithm, or with none, is refused; the algorithm is never taken from the token alone |
| Callback address | one for the user port and one for the admin port, each built from the configured public address of that port (`user.public_url`, `admin.public_url`) plus `/login/oidc/callback`, never from the `Host` header of a request. A port without a public address offers no OIDC login |
| Calls to the provider | go through `upstream`, the one package that opens connections to hosts outside mirror (`docs/concepts/06-architecture.md`): `https` only, with size and time limits. The provider can be on a private address when the operator names its exact host in `oidc.private_host`, as for an upstream; `oidc.ca_file` holds the certificate authority of that host ([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)) |

| Claim | Used for |
|---|---|
| `iss` and `sub` together | the identity of the user; the only pair the specification calls stable (Core, section 5.7) |
| `email`, `name` | display only, never to find a user: both can change or be given to another person |
| `preferred_username` | the user name at the first login only, see below; never to find a user |
| the groups claim, `groups` unless `oidc.role_claim` names another | the role, through the mapping `oidc.role_map`, such as `mirror-admins` to `admin`, `mirror-security` to `security-admin`, `engineering` to `developer`. It is not a standard claim (Core, section 5.1), so its name is a setting. Its value is a list of strings, or one string that is one group, as some providers write a claim with a single value. mirror takes it from the ID token, or, when it is not there, from the UserInfo endpoint |
| UserInfo endpoint | read only with the access token of this login, sent as a bearer token over TLS. The answer counts only when its `sub` equals the `sub` of the ID token (Core, sections 5.3 and 5.3.2) | the groups of another user, or an answer to another login, become the role of this user |

| Case | Behavior |
|---|---|
| Several groups match | the highest role counts |
| No group matches | the login is refused: `no role for this account; ask an admin to map one of your groups`. There is no default role, so a new account at the provider gets no access until someone maps a group. A user that mirror knows is disabled, which ends its sessions and revokes its tokens at once; only an admin enables it again |
| A role without the admin port, on the admin port | the role is stored for a user that mirror knows, which ends its sessions, and the login is refused. A first login is refused without creating the user |
| The groups change at the provider | the role is worked out at every login and cannot be edited in mirror; a change takes effect at the next login, at most 12 hours later (the session lifetime) |
| The user is removed at the provider | mirror learns it only at that user's next login, and personal tokens work until they expire. When a person leaves, disable the user in mirror: that ends the sessions and the tokens at once |
| Provider down: new OIDC login | refused: `OIDC login failed` with `the provider did not answer; try again, or use the break-glass admin`. After a failed discovery, mirror asks the provider again at the next login at the earliest 10 seconds later, so a flood of logins does not flood the provider |
| The provider rotates its keys | an ID token signed with a key that mirror does not know makes mirror fetch the key set again, at most once in 10 seconds ([Core](https://openid.net/specs/openid-connect-core-1_0.html), section 10.1.1). A token without `kid` whose signature fails against the one key of the set counts the same. The next login after a rotation works without a restart. mirror fetches the discovery document and the key set again at the first login a day after the last fetch, so a key that the provider withdrew checks tokens for at most a day |
| Many logins at once | mirror keeps at most 10000 open logins of 10 minutes each, and at most 10 of one client: an IPv4 address or an IPv6 /64, as the lockout counts. A new login past either limit pushes out the oldest open login of the same client, or is refused until older ones expire, before the provider is asked. One client cannot fill the table, so it cannot push out the logins of others. Clients behind one NAT share the 10. The record holds only a hash of the login cookie |
| A callback without an open login | answered with `the login expired or was used; start it again`, and nothing else happens: no lockout count, no audit log entry. The callback is a `GET` that any page can make a browser send, so counting it would let another site lock a client out |
| An answer to an open login that fails a check | refused: `the answer of the provider failed a check`. It counts toward the lockout of the client address, like a wrong password, and writes `login.fail`. The log names only the stage that failed (`callback`, `token`, `id-token`, `userinfo`), never what the provider or the browser sent |
| Before the setup | the OIDC login is closed: the first admin comes from the setup, not from a group mapping |
| OIDC would be the only way in | while local accounts are off (`auth.local_accounts`) and no break-glass admin exists, the OIDC login stays closed and says so: `OIDC would be the only way in; create the break-glass admin on the host`. mirror still starts, so that the command line on the host can create the break-glass admin |
| Provider down: sessions that exist, tokens, local accounts, and the break-glass admin | keep working; mirror checks them without the provider |
| Provider down: start of mirror | mirror starts and serves packages; only the OIDC login stays closed until the provider answers |

### The user of an OIDC login

| Topic | Rule |
|---|---|
| Identity | the pair of `iss` and `sub`, stored as such. Never `email` or `preferred_username`: both can change or be given to another person |
| First login | creates the user with the role of its groups and writes `user.create` with the source `oidc-login` |
| User name | `preferred_username` when it passes the rules of a local user name, is not reserved, and no other user has it; otherwise `oidc-` and the first 12 hex digits of the SHA-256 of the issuer, a zero byte, and the subject. Reserved are `break-glass`, `system`, `mirror`, `admin`, `root`, and every name that starts with `oidc-`, in any case. A local user cannot take a name that starts with `oidc-` either, so a made name never collides with a picked one. When another user took the name between the check and the write, the user gets the made name |
| Later login | finds the user by `iss` and `sub`. It never renames the user. When the groups give another role, mirror sets it, ends the other sessions of the user, and writes `user.change` |
| The last enabled admin loses the role | a later login may set a role below admin for the last enabled admin, or disable it when no group maps: the provider is the authority on the groups, and the break-glass admin is the way back. The `user.change` or `user.disable` entry then carries the note `last-admin=removed`, and mirror raises the critical alert `last-admin-removed`, whose text names no user ([alerts](12-alerts-and-metrics.md#security-events)) |
| A local user with the same name | an OIDC identity never attaches to an existing local user by name; only an admin can link the two |
| A disabled user | the login is refused with `login.fail` |
| Audit | `login.ok` and `login.fail` with the method `oidc`. An entry never holds a code, a token, or a claim that the provider sent |

## Break-glass admin

One local account with the role admin for when OIDC does not work: the provider is down, or its settings are broken.
It logs in on the admin port only.

| Topic | Rule |
|---|---|
| How it is created | by an admin in the login settings, or by the command line on the host. The admin web UI does not turn OIDC on while local accounts are off (`auth.local_accounts`) and no break-glass admin exists |
| Its secret | mirror makes it (at least 128 random bits) and shows it once. No person picks it, so it cannot be guessed or reused from another account. The operator keeps it offline, in a password safe or a sealed envelope. mirror stores only its hash, like a password; it is never in the config file, a log, or an API response |
| When it works | always, not only while the provider is down: mirror cannot tell an outage from a broken setting, and both need it |
| Limits | a session lasts 1 hour at most, 15 minutes idle, so the account is not used for daily work; failed attempts on the admin port get the same waits and the same limit of 100 as a local account. On any other port its name is a name that is no account, so tries there neither make it wait nor disable it |
| Record and alert | every attempt is in the audit log with the client address and the result, and every attempt, failed or not, raises an alert, so a use that nobody planned is seen at once. The alert writes at most one log line a minute, with the count of attempts, so a flood of attempts does not flood the log |
| Rotation | by an admin, or by the command line on the host when the secret is lost; the new secret is shown once. Rotate after every use: a used secret has left the safe |
| Tokens | it creates no token, personal or machine: the account is for an emergency session of 1 hour at most, and a token would outlive the rotation of its secret |

## Sessions

The user web UI and the admin web UI have separate sessions, and mirror keeps them apart on the server. A browser
does not: "Cookies do not provide isolation by port", so a cookie that one port of a host set is also sent to the
other port ([RFC 6265](https://www.rfc-editor.org/rfc/rfc6265.html#section-8.5), section 8.5).

| Topic | Rule | Reason |
|---|---|---|
| Session id | 256 random bits from `crypto/rand`; the database stores only its SHA-256 hash | a copied database holds no usable session (OWASP session management asks for at least 128 bits) |
| Bound to its port | the stored session records the port whose login created it, and each port accepts only its own sessions, under whatever cookie name the id arrives | a session of the user port is never an admin session, also for a user who is an admin |
| Login on the admin port | always a login of its own, for security admins and admins only; a session of the user port does not count | a stolen session or password of the user port gives no way to change settings |
| Cookie | `__Host-mirror_user` on the user port and `__Host-mirror_admin` on the admin port, each with `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, no `Domain`, no `Max-Age`. A port reads only its own name. Only a port in plain HTTP mode differs, see below | with one name, a login on one port would overwrite the session of the other port on the same host |
| Lifetime | 12 hours after login, whatever the activity (`auth.max_session_age`); 30 minutes without a request from the user (`auth.idle_timeout`) | a stolen cookie has an end, and an unattended browser logs itself out ([NIST](https://pages.nist.gov/800-63-4/sp800-63b.html), section 2: 12 hours at the highest assurance level, at most 1 hour idle; OWASP: 15 to 30 minutes idle) |
| New id | at every login; the login ends the session of the cookie it replaces, with an audit log entry | an id planted before the login is worthless afterward (session fixation), and a copied cookie of the old session too |
| Open sessions | at most 10 for each user; a new login ends the oldest beyond that, with an audit log entry | a script that logs in again and again cannot fill the session table |
| Logout | a `POST`; deletes the session on the server and clears the cookie of that port. A session at the OIDC provider stays | the cookie is dead even if someone copied it |
| Forced end | all sessions of a user, on both ports, end when the password or the role changes or the user is disabled; an admin can end any session. Turning `auth.local_accounts` off ends the sessions of local accounts, with an audit log entry by mirror | a removed right is gone at once |
| Sweep | every 5 minutes, and at the start, mirror deletes the sessions past their lifetime or idle timeout in one step, with one audit log entry that counts them | a session that is over is refused at its next request anyway; the sweep keeps the table and the counts of open sessions true |

| Cookie flag | Effect ([MDN, Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie)) |
|---|---|
| `Secure` | sent only over `https`. Every port uses TLS by default, loopback included ([decision 0019](../decisions/0019-tls-on-by-default.md)), so this is the cookie on every address and in every TLS mode but plain HTTP, also behind a reverse proxy that ends TLS |
| `HttpOnly` | scripts in the page cannot read the cookie |
| `SameSite=Strict` | not sent on any request that another site started, including a followed link: a link to mirror from another site shows the login page first. Two ports of one host are the same site ([MDN, Site](https://developer.mozilla.org/en-US/docs/Glossary/Site)), so this flag does nothing between the user port and the admin port |
| `__Host-` prefix, `Path=/`, no `Domain` | the browser accepts the cookie only from this exact host over a secure connection, so another host of the same domain cannot set or overwrite it. The prefix does not name a port |
| `SameSite=Lax`, only on the login cookie of the OIDC flow | sent on the way back from the provider, which is a navigation that another site started. This cookie holds no session |

Protection against requests from another origin; the port is part of the origin, so the two ports are two origins:

| Layer | What it does |
|---|---|
| `http.CrossOriginProtection` from the Go standard library, around every route of the user port and of the admin port | rejects with `403` a request that is not `GET`, `HEAD`, or `OPTIONS` when its `Sec-Fetch-Site` header is neither `same-origin` nor `none`, or, without that header, when the host and port of its `Origin` header differ from `Host`. The type exists since Go 1.25 ([net/http](https://pkg.go.dev/net/http#CrossOriginProtection)) and is in the Go version that `go.mod` pins. mirror sets no trusted origins and no bypass patterns |
| The same check between the two ports | a request that a page of the user port sends to the admin port carries the admin cookie, and its `Sec-Fetch-Site` is `same-site`, not `same-origin` ([MDN, Sec-Fetch-Site](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Sec-Fetch-Site)). It is rejected. For a browser this check, not the cookie, separates the two ports |
| A stricter rule for browsers | the type lets a request with neither header through, because a command line client sends none. mirror rejects such a request when it carries a session cookie ([OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html) recommends blocking when the header is absent) |
| The API checks every method | a browser adds Basic credentials that it cached for the origin by itself, so an API token sent with Basic is an ambient credential like a cookie. The API runs the check of the type on every method, `GET` included, and refuses cookies ([08](08-api.md#cross-origin-requests)) |
| No state change by `GET`, `HEAD`, or `OPTIONS` | the type always lets these through. The one `GET` that starts a session, the OIDC callback, is protected by `state`, `nonce`, and PKCE |
| No CORS headers | a page of another origin, the other port included, cannot read an answer |

### A web UI on a port in plain HTTP mode

A port speaks plain HTTP only when the operator set that mode for it in writing, with `<port>.tls = "off"`
([decision 0019](../decisions/0019-tls-on-by-default.md)). A browser does not send a `Secure` cookie there, so on
such a port, and only there, the cookie is `mirror_user` or `mirror_admin`, without `Secure` and without the
`__Host-` prefix. Every other rule of this section stays. What is lost in this mode:

| Lost | Consequence |
|---|---|
| Secrecy on the network | passwords, the break-glass secret, session cookies, and API tokens cross the network in clear text. Whoever reads the traffic logs in, or uses a session until it ends |
| Integrity on the network | whoever can change the traffic can change every page and request and set a cookie of that name. mirror cannot make up for this or for the row above |
| The `__Host-` guarantee | another host of the same domain can set or overwrite the cookie ([RFC 6265](https://www.rfc-editor.org/rfc/rfc6265.html#section-8.6), section 8.6). The new id at every login still keeps a planted id from becoming a session |
| `Sec-Fetch-Site` | browsers send it only to an address they treat as secure, such as one with `https` ([Fetch Metadata](https://www.w3.org/TR/fetch-metadata/), section 3). The check falls back to `Origin` against `Host`, which still tells the two ports apart, and the stricter rule above rejects a request with a cookie and no `Origin` |

## Secrets and who can read them

| Secret | Kept as | Who can read it |
|---|---|---|
| Password, break-glass secret, token secret, session id | only a hash in the database, as the sections above say | nobody; a lost one is replaced, not read |
| OIDC client secret | a reference in the config file, or an encrypted field in the database | the service user; no role and no API returns it |
| Setup code | the file `setup-code`, mode 0600, until setup ends ([first start](#first-start)) | the operator |
| Key of the CA of mirror | a file only the service user can read, kept like the database key and outside the storage folder | the operator. No role, web UI, API, or command returns it: whoever holds it can issue a certificate that every client of this installation trusts. Whether the CA can be limited to the names of this installation is decided in issue #101 |

## Settings and fixed values

`docs/use/config-reference.md` owns the keys, their defaults, and their ranges. The settings of this page are
`auth.local_accounts`, `auth.token_expiry`, `auth.token_max_expiry`, `auth.token_rotation_overlap`,
`auth.max_session_age`, `auth.idle_timeout`, `auth.password_min_length`, `policy.approve_own_request`,
`policy.allow_malware_release`, `mirrors.<name>.pull_without_token`, and the keys under `[oidc]`.

Everything else on this page is fixed: the expiry warning, the waits and the limit for failed logins, the
break-glass session, the lifetime of the login cookie, the sizes of secrets and salts, the cookie flags, and what a
token cannot hold.

## Fail closed

Every case below, and every login, logout, and change to a user, role, or token, goes to the audit log without secrets.

| Case | What mirror does |
|---|---|
| No credential, or an unknown token | `401`; the answer does not say whether a token with that id exists |
| Expired or revoked token, with the right secret | `401`: `token ci-runner-1 expired on 2026-12-01; create a new one`. On the repository port the answer is the one of an unknown token. |
| Token or user without the needed scope or role | `403` |
| Token with a scope this version does not know | the whole token is refused, not cut down to the scopes that are known |
| User whose stored role is unknown | no permissions; the login is refused and names the role |
| Unknown role in the config file or in the group mapping | mirror does not start, or a reload changes nothing; the error names the line |
| OIDC settings incomplete: no issuer, an issuer without `https`, an unreadable client secret, an empty group mapping | mirror does not start, or a reload changes nothing; the error names the setting |
| Provider not reachable, discovery `issuer` differs, or an ID token fails a check | that OIDC login is refused with the reason; everything else keeps running |
| Session expired, unknown, or created on the other port | a `GET` or `HEAD` goes to the login page of that port with `303`; every other method gets `401` |
| Reader or developer logs in on the admin port | refused after the password or the OIDC login was checked: `this account has no admin role; use the user web UI` |
| Disabled user | sessions end and personal tokens are revoked at once; enabling the user restores neither |
| The database cannot be read while a credential is checked | the request is refused with `503`, never let through; on the repository port with the code `auth-unavailable` |

On the repository port, every `401` has the problem type `unauthenticated`, a `Bearer` and a `Basic` challenge
(`WWW-Authenticate: Bearer realm="mirror"` and `Basic realm="mirror"`), and one fixed text: a missing, malformed,
unknown, wrong, expired, and revoked pull token, and an API token, get the same answer. A package client prints the
body to people who may share a CI log, and the expiry date of a token named in it helps nobody there; the admin and
the token owner see it in the web UI.

## Open decisions

All four are decided; the rules are in the sections above.

### 1. OIDC: a library or our own implementation

Decided: [decision 0023](../decisions/0023-oidc-own-implementation.md).

### 2. Password hash

Decided: [decision 0024](../decisions/0024-argon2id-password-hash.md).

### 3. How the command line on the host is authorized

Decided: [decision 0034](../decisions/0034-local-socket-for-commands.md).

### 4. Approving one's own request in an installation with one person

Decided: [decision 0029](../decisions/0029-settings-that-open-a-strict-default.md).

## Roles in the user flows

The six flows of `docs/concepts/02-user-flows.md`. Every step has a principal that may perform it.

| Flow | Step | Port | Who may |
|---|---|---|---|
| 1. First start and setup | read the setup code and the fingerprint of the CA certificate on the host | none | the operator (operating system account) |
| | create the first admin | admin | whoever holds the setup code; without the admin web UI the operator, through the local socket |
| | check and change the security defaults | admin | security admin, admin |
| 2. Add an upstream as a mirror | add the mirror, set upstream credentials | admin | admin |
| | keep the inherited policy or change it | admin | security admin, admin |
| 3. Connect a client | open the page with the config snippet | user, admin | reader and higher |
| | create a pull token for one's own machine | user, admin | developer and higher |
| | create a machine pull token for CI | admin | admin |
| | pull packages | repository | the pull token |
| 4. A version is blocked | get the error with the reason | repository | the pull token |
| | see why and until when | user, admin | reader and higher |
| | ask for an exemption | user, admin | developer and higher |
| | approve it with an expiry | admin | security admin or admin; the user who asked only where the setting for one's own request is on |
| | grant an exemption without a request | admin | security admin or admin, as an own approval: only where the setting for one's own request is on |
| 5. Incident response | block a package now | admin | security admin, admin |
| | see who pulled it | admin | security admin, admin |
| | revoke a leaked token | user or admin for one's own, admin for any other | its owner, or an admin |
| 6. Headless operation | write the config file, check it, start or reload | none | the operator (operating system account) |
| | create users and tokens on the command line | none | the operator, through the local socket |
