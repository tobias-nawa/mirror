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
| Operator on the host | none: command line and config file | operating system account | [open decision 3](#open-decisions) |

- The user port offers what a reader or a developer may do; the admin port offers everything, including that
  ([decision 0015](../decisions/0015-three-ports.md)). The admin port refuses the login of a reader or a developer.
- A request without a valid credential gets `401` on every port, unless open decision 1 of
  `docs/concepts/03-security-defaults.md` changes it. The exceptions are the login pages and the bare `/healthz`.
- Each credential works in one place only. A pull token is refused on the user port and the admin port. An API token
  is refused on the repository port and on web UI routes. A session cookie is refused on API routes and on the other
  port. A token stolen from a CI job therefore never reaches a route that changes settings.

## Roles and permissions

A user has exactly one role. The roles are ordered: each role includes everything the role before it may do. Files
and commands write the roles as `reader`, `developer`, `security-admin`, and `admin`. A scope is one permission
carried by a token; the scope names are the names in the second column. The column "Port" says where the action has
a route. A security admin or admin who logs in on the user port gets only what the user port offers.

| Action | Scope | Port | reader | developer | security admin | admin |
|---|---|---|---|---|---|---|
| See mirrors, packages, versions, and each decision with its reason (why a version is blocked); open the client setup page | `packages.read` | user, admin | yes | yes | yes | yes |
| Change one's own password; end one's own sessions; create, rotate, and revoke one's own tokens | none | user, admin | yes | yes | yes | yes |
| Pull packages, with a pull token of one's own | `pull` | repository | - | yes | yes | yes |
| Ask for an exemption; see and withdraw one's own requests | `exemptions.request` | user, admin | - | yes | yes | yes |
| Approve or reject a request of another user, with an expiry; revoke an exemption | `exemptions.approve` | admin | - | - | yes | yes |
| Block a package or a version | `packages.block` | admin | - | - | yes | yes |
| Change policy and security defaults: cooldown, allow and deny lists, private namespaces, dry run | `policy.write` | admin | - | - | yes | yes |
| Read the audit log (who pulled what, who changed what) | `audit.read` | admin | - | - | yes | yes |
| Read metrics and detailed health | `metrics.read` | admin | - | - | yes | yes |
| Download a quarantined file for analysis; delete it | `quarantine.read`, `quarantine.write` | admin | - | - | yes | yes |
| Manage mirrors: add, change, remove, set upstream credentials | `mirrors.write` | admin | - | - | - | yes |
| Change cache settings; pin and evict | `cache.write` | admin | - | - | - | yes |
| Manage users and their roles | `users.write` | admin | - | - | - | yes |
| Manage machine tokens and the tokens of other users | `tokens.write` | admin | - | - | - | yes |
| Change login settings: local accounts, OIDC, break-glass admin | `auth.write` | admin | - | - | - | yes |

Where least privilege (LP) and separation of duties (SoD) apply:

| Rule | Kind | What it prevents |
|---|---|---|
| The reader changes nothing, has no pull token, and does not see the audit log | LP | a read-only account learns who pulled what |
| The developer can ask for an exemption but cannot grant one | LP | a developer account lets a new version through |
| The security admin decides about packages and quarantined files but cannot create users, tokens, or mirrors | LP | a taken-over account makes a second account to hide behind |
| No token holds `users.write`, `tokens.write`, or `auth.write`; they need a logged-in admin or the command line on the host | LP | a leaked token creates a user, makes another token, or changes how people log in |
| A request for an exemption is never approved by the user who made it, whatever the role (one person: [open decision 4](#open-decisions)) | SoD | one taken-over or hurried account lets a new version through alone |
| No user changes their own role or enables their own disabled account | SoD | an account raises its own rights |
| The last enabled admin cannot be removed, disabled, or given a lower role | | an installation locks itself out |
| No role can change or delete an audit log entry | SoD | an admin, who may do everything else, hides what was done |
| Blocking needs one person and no request | | a block that waits for a second person during an incident |

## Tokens

| Kind | Port | Scopes | Belongs to | Created by |
|---|---|---|---|---|
| Personal pull token | repository port | `pull`, for all mirrors or for named mirrors | a user | that user (developer or higher) |
| Machine pull token | repository port | `pull`, for all mirrors or for named mirrors | nobody; it has a name such as `ci-runner-1` | an admin, or the command line |
| Personal API token | user API, admin API | a subset of what the owner's role may do | a user | that user; with any scope other than `packages.read` and `exemptions.request`, on the admin port only |
| Machine API token | user API, admin API | any scopes except `exemptions.approve` | nobody; it has a name such as `siem-export` | an admin, or the command line |

- A personal token never does more than its owner may do at that moment, and stops working when the owner is disabled.
- The scopes decide what an API token does, on both APIs. The user API has routes only for `packages.read` and
  `exemptions.request`, so any other scope does nothing there. On the admin API a token does what its scopes say and
  no more: a token with only those two scopes gets only those two things, also on the admin port.
- An approval is a person's decision, so a machine token cannot approve. A request made with a machine token counts as
  a request of the admin who created that token, so nobody approves their own request through a token.

| Property | Rule | Reason |
|---|---|---|
| Format | `mirror_pull_<id>_<secret>` or `mirror_api_<id>_<secret>`; the secret is 256 random bits from `crypto/rand` | a secret scanner finds a leaked token by its prefix; the id names the token in logs without revealing it |
| Shown | once, when it is created; never again in a web UI, an API, the command line, or a log | a later reader of a screen or a log gets nothing usable |
| Stored | id, name, scopes, owner, expiry, last use, and only the SHA-256 hash of the secret, compared in constant time | a copied database holds no usable token. A fast hash is enough for a random secret of this length ([OWASP session management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)); a slow hash would cost CPU on every package request |
| Sent | in the `Authorization` header, as a bearer token or as the password of HTTP Basic authentication; never as a query parameter. With Basic the user name is not checked; client snippets write `token` | addresses with their query end up in logs and proxies; some package clients only know Basic |
| Expiry | every token expires: after 90 days unless a lifetime is given, after 365 days at most. An alert comes 14 days before a machine token expires | a forgotten token stops working by itself; an expired token fails closed and stops the builds that use it |
| Rotation | creates a successor with the same name, scopes, and owner; the old token works for 24 more hours (7 days at most), then it is revoked | a pipeline changes its secret without a failed build |
| Revocation | by the owner or an admin; in effect from the next request. Expired and revoked tokens stay in the list with their id | a leak is closed without a restart, and a later use shows up in the audit log under the right name |

What a leaked token can do at most, until it is revoked or expires (every use is in the audit log with its id):

| Leaked | Can | Cannot |
|---|---|---|
| Pull token | download every version its mirrors serve, including packages from upstreams that need credentials (limit such a token to named mirrors); make mirror fetch and cache more of them | change anything, get a blocked version, read the audit log, use the user port or the admin port |
| API token | what its scopes say; for a personal token no more than the owner's role | create users or tokens, change login settings, approve a request of its own owner |

## First start

With no user in the database, the admin port serves only the setup wizard, and no other port has it or a login. The
wizard asks for the setup code: a random value that mirror writes at the first start into a file only the service
user can read. Without it, another account on the same host could reach the loopback port first and make itself
admin. The code works once. Without the admin web UI, the command line creates the first admin, a local account.

The wizard and every login run over TLS by default, with a certificate from the CA that mirror creates at the first
start ([decision 0019](../decisions/0019-tls-on-by-default.md)). The browser does not know that CA and warns once. The
admin compares the fingerprint of the CA certificate in that warning with the one mirror shows at the start, then
trusts the CA certificate. Otherwise someone on the network path could show a login page of their own.

## Local accounts

Password rules. NIST means [SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html), sections 3.1.1.2 and 3.2.2.

| Rule | Value | Source or reason |
|---|---|---|
| Length | at least 15 characters; up to 128 are accepted and none are cut off | NIST: 15 when the password is the only factor; accept at least 64; verify the whole password |
| Characters | every printing ASCII character, the space, and Unicode; one code point counts as one character; no rules such as "one digit, one symbol"; no hints or security questions; paste and password managers work | NIST |
| Blocklist | the whole password is compared with a list of common and leaked passwords built into the binary, and with the user name | NIST |
| Change | never on a schedule; forced when an admin marks the password as compromised; a change ends all sessions of the user | NIST |
| Failed logins | after 5 failures in a row for one account, the wait before the next try doubles from 30 seconds up to 1 hour; after 100 in a row the password is disabled until an admin sets a new one. A wrong user name gets the same answer and the same wait, so the login does not reveal which accounts exist | NIST: at most 100 in a row; a growing wait "30 seconds up to an hour" is its example |
| Second factor | none for local accounts in the first version, which is why the minimum is 15; a team that needs one uses OIDC | |
| Forgotten password | an admin, or the command line, sets a one-time password that has to be changed at the next login; mirror sends no reset mail | a reset link is one more way in |
| Unicode normalization | none: the UTF-8 bytes are compared. NIST recommends NFC; the Go standard library has no normalization | a password with non-ASCII characters can fail when typed on another device |
| Hash algorithm | [open decision 2](#open-decisions); the stored value names the algorithm and its parameters; one random salt of 16 bytes per password (NIST: at least 32 bits) | after a change of either, a password is hashed again at the user's next login ([OWASP password storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)) |
| Hash at rest | encrypted per field, like every secret in the database ([decision 0003](../decisions/0003-sqlite-encrypted-store.md)) | the keyed step with a separately stored key that NIST recommends: a copied database alone cannot be attacked offline |

## OIDC login

mirror is a client of one OpenID Connect provider. It uses the authorization code flow
([OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), section 3.1) with PKCE
([RFC 7636](https://datatracker.ietf.org/doc/html/rfc7636)), as
[RFC 9700](https://datatracker.ietf.org/doc/html/rfc9700) recommends for clients with a secret.

1. The user picks the OIDC login. mirror makes a `state`, a `nonce`, and a PKCE `code_verifier` (32 random bytes),
   keeps them on the server under a login cookie that lives 10 minutes, and sends the browser to the provider with
   `response_type=code`, `scope=openid`, and the `S256` challenge.
2. The provider logs the user in and sends the browser back to the fixed callback address of the port where the
   login started.
3. mirror compares `state`, then trades the code for an ID token at the provider's token endpoint, with its client
   secret and the `code_verifier`. A code that was stolen on the way is useless without the verifier.
4. mirror checks the ID token as section 3.1.3.7 says: issuer, audience, expiry, `nonce`, and signature.
5. mirror finds or creates the user, works out the role from the claims, and starts a session on that port.

| Setting | Rule |
|---|---|
| Issuer | an `https` address; the `issuer` in the provider's discovery document has to be identical to it ([Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html), section 4.3) |
| Client secret | a reference in the config file ([decision 0007](../decisions/0007-config-file-equal-to-web-ui.md)), or an encrypted field in the database |
| Callback address | one for the user port and one for the admin port, each built from the configured public address of that port, never from the `Host` header of a request. A port without a public address offers no OIDC login |
| Calls to the provider | go through `upstream`, the one package that opens outbound connections (`docs/concepts/06-architecture.md`): `https` only, with size and time limits. The provider is a host the operator names, so `upstream` allows that exact host on a private address. This is the mechanism of option b of open decision 3 in `docs/concepts/03-security-defaults.md` |

| Claim | Used for |
|---|---|
| `iss` and `sub` together | the identity of the user; the only pair the specification calls stable (Core, section 5.7) |
| `email`, `name` | display only, never to find a user: both can change or be given to another person |
| the groups claim, `groups` unless configured otherwise | the role, through a mapping such as `mirror-admins` to `admin`, `mirror-security` to `security-admin`, `engineering` to `developer`. It is not a standard claim (Core, section 5.1), so its name is a setting |

| Case | Behavior |
|---|---|
| Several groups match | the highest role counts |
| No group matches | the login is refused: `no role for this account; ask an admin to map one of your groups`. There is no default role, so a new account at the provider gets no access until someone maps a group |
| The groups change at the provider | the role is worked out at every login and cannot be edited in mirror; a change takes effect at the next login, at most 12 hours later (the session lifetime) |
| The user is removed at the provider | mirror learns it only at that user's next login, and personal tokens work until they expire. When a person leaves, disable the user in mirror: that ends the sessions and the tokens at once |
| Provider down: new OIDC login | refused: `OIDC login failed: the provider did not answer. Try again, or use the break-glass admin.` |
| Provider down: sessions that exist, tokens, local accounts, and the break-glass admin | keep working; mirror checks them without the provider |
| Provider down: start of mirror | mirror starts and serves packages; only the OIDC login stays closed until the provider answers |

## Break-glass admin

One local account with the role admin for when OIDC does not work: the provider is down, or its settings are broken.
It logs in on the admin port only.

| Topic | Rule |
|---|---|
| How it is created | by an admin in the login settings, or by the command line on the host. The admin web UI does not turn OIDC on while local accounts are off and no break-glass admin exists |
| Its secret | mirror makes it (at least 128 random bits) and shows it once. No person picks it, so it cannot be guessed or reused from another account. The operator keeps it offline, in a password safe or a sealed envelope. mirror stores only its hash, like a password; it is never in the config file, a log, or an API response |
| When it works | always, not only while the provider is down: mirror cannot tell an outage from a broken setting, and both need it |
| Limits | a session lasts 1 hour at most, 15 minutes idle, so the account is not used for daily work; failed attempts get the same waits and the same limit of 100 as a local account |
| Record and alert | every attempt is in the audit log with the client address and the result, and every attempt, failed or not, raises an alert, so a use that nobody planned is seen at once |
| Rotation | by an admin, or by the command line on the host when the secret is lost; the new secret is shown once. Rotate after every use: a used secret has left the safe |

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
| Lifetime | 12 hours after login, whatever the activity; 30 minutes without a request from the user | a stolen cookie has an end, and an unattended browser logs itself out ([NIST](https://pages.nist.gov/800-63-4/sp800-63b.html), section 2: 12 hours at the highest assurance level, at most 1 hour idle; OWASP: 15 to 30 minutes idle) |
| New id | at every login | an id planted before the login is worthless afterward (session fixation) |
| Logout | a `POST`; deletes the session on the server and clears the cookie of that port. A session at the OIDC provider stays | the cookie is dead even if someone copied it |
| Forced end | all sessions of a user, on both ports, end when the password or the role changes or the user is disabled; an admin can end any session | a removed right is gone at once |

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
| No state change by `GET`, `HEAD`, or `OPTIONS` | the type always lets these through. The one `GET` that starts a session, the OIDC callback, is protected by `state`, `nonce`, and PKCE |
| No CORS headers | a page of another origin, the other port included, cannot read an answer |

### A web UI on a port in plain HTTP mode

A port speaks plain HTTP only when the operator set that mode for it in writing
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
| Setup code | a file only the service user can read, until the first admin exists | the operator |
| Key of the CA of mirror | a file only the service user can read, kept like the database key and outside the storage folder | the operator. No role, web UI, API, or command returns it: whoever holds it can issue a certificate that every client of this installation trusts. Limiting the CA to the names of this installation is not decided (decision 0019) |

## Settings and fixed values

| Setting | Default | Range |
|---|---|---|
| Lifetime of a token that is created without one | 90 days | 1 day up to the longest lifetime |
| Longest lifetime of a token | 365 days | 1 to 365 days: stricter only |
| Session lifetime | 12 hours | 15 minutes to 12 hours: stricter only |
| Session idle timeout | 30 minutes | 5 to 30 minutes: stricter only |
| Shortest password | 15 characters | 15 to 128: stricter only |

The OIDC issuer, client, groups claim, and group mapping are settings too. Everything else on this page is fixed:
the longest rotation overlap, the expiry warning, the waits and the limit for failed logins, the break-glass session,
the lifetime of the login cookie, the sizes of secrets and salts, the cookie flags, and what a token cannot hold.

## Fail closed

Every case below, and every login, logout, and change to a user, role, or token, goes to the audit log without secrets.

| Case | What mirror does |
|---|---|
| No credential, or an unknown token | `401`; the answer does not say whether a token with that id exists |
| Expired or revoked token, with the right secret | `401`: `token ci-runner-1 expired on 2026-12-01; create a new one` |
| Token or user without the needed scope or role | `403` |
| Token with a scope this version does not know | the whole token is refused, not cut down to the scopes that are known |
| User whose stored role is unknown | no permissions; the login is refused and names the role |
| Unknown role in the config file or in the group mapping | mirror does not start, or a reload changes nothing; the error names the line |
| OIDC settings incomplete: no issuer, an issuer without `https`, an unreadable client secret, an empty group mapping | mirror does not start, or a reload changes nothing; the error names the setting |
| Provider not reachable, discovery `issuer` differs, or an ID token fails a check | that OIDC login is refused with the reason; everything else keeps running |
| Session expired, unknown, or created on the other port | the login page of that port |
| Reader or developer logs in on the admin port | refused after the password or the OIDC login was checked: `this account has no admin role; use the user web UI` |
| Disabled user | sessions and personal tokens end with the next request |
| The database cannot be read while a credential is checked | the request is refused with `503`, never let through |

## Open decisions

These are the maintainer's. The rest of this page holds for every option.

### 1. OIDC: a library or our own implementation

| Option | For | Against |
|---|---|---|
| `github.com/coreos/go-oidc/v3` (Apache-2.0; v3.22.0 of 2026-12-03) with `golang.org/x/oauth2` (BSD-3-Clause) | discovery, key fetching, and the ID token checks are written and maintained; `x/oauth2` has PKCE helpers | four modules enter the build: these two, `github.com/go-jose/go-jose/v4`, and `cloud.google.com/go/compute/metadata` (both Apache-2.0). Each needs a pin, a license entry, and a record ([decision 0001](../decisions/0001-go-static-binary-few-dependencies.md)). The JOSE library handles far more formats than one ID token needs. The library has to take its HTTP client from `upstream` |
| Own implementation on the standard library, with signature check | no dependency. The needed part is small: one discovery document, one token request, and a signature check with `crypto/rsa` and `crypto/ecdsa` for a fixed list of `RS256` (every provider has to offer it, Discovery section 3) and `ES256` | parsing and checking the token becomes security code of our own. It needs test vectors, fuzzing, and care with known mistakes such as taking the algorithm from the token |
| Own implementation without signature check | the least code. Core section 3.1.3.7 allows TLS validation in place of the signature when the ID token comes straight from the token endpoint | one layer only, the TLS connection to the provider: a forged token is not caught by keys that mirror fetched earlier |

Recommendation: our own implementation with signature check, because the needed part is small and the ID token
arrives over TLS straight from the token endpoint, so a mistake in our check does not open the login by itself.

### 2. Password hash

| Option | For | Against |
|---|---|---|
| Argon2id from `golang.org/x/crypto/argon2` (BSD-3-Clause), at least 19 MiB of memory, 2 iterations, 1 thread | first choice of [OWASP password storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html), which gives these numbers as the minimum; every guess needs that memory, so guessing in parallel is expensive | a dependency with a record under decision 0001. The module `golang.org/x/crypto` lists `x/net`, `x/sys`, `x/term`, and `x/text` in its `go.mod`. The standard library of the pinned Go version has no `crypto/argon2` |
| PBKDF2-HMAC-SHA256 from `crypto/pbkdf2` in the standard library, 600,000 iterations | no dependency. OWASP gives this number and prefers PBKDF2 where FIPS 140 is required; NIST SP 800-63B-4 points to the approved schemes of SP 800-132 | a guess needs no memory, so guessing in parallel is cheap. OWASP lists it after Argon2id, scrypt, and bcrypt, which also come from `golang.org/x/crypto` |

Recommendation: Argon2id, because a password is the one secret here that a person picks, and the dependency is one
package from the Go project. The stored format lets a later change take effect login by login.

### 3. How the command line on the host is authorized

| Option | For | Against |
|---|---|---|
| The command line works on the database directly; whoever may read the database key file may run it | works when the server is down and when nobody can log in: first setup, a lost break-glass secret, headless operation. No new trust: whoever can write the config file controls mirror already | a second way to the data next to the admin API; the audit log names an operating system account, not a mirror user |
| The command line is a client of the admin API and needs an API token | one way in; every action has a mirror principal | cannot create the first admin or repair a lockout, and tokens cannot hold `users.write`, `tokens.write`, or `auth.write` |

Recommendation: direct access for the `user` and `token` subcommands and for the break-glass admin, because these
are the cases where no login works yet or anymore.

### 4. Approving one's own request in an installation with one person

| Option | For | Against |
|---|---|---|
| Never. One person writes exemptions into the config file | no setting that weakens the rule | the detour adds no second person, only an edit and a reload |
| A setting, off by default, that lets a security admin or admin approve their own request; every such approval raises an alert | one person can run mirror from the admin web UI; the weaker mode is a recorded choice of the operator | a taken-over admin account can turn the setting on, so the alert is the only control left |

Recommendation: the setting, off by default, because an installation with one person has no second approver in
either option.

## Roles in the user flows

The six flows of `docs/concepts/02-user-flows.md`. Every step has a principal that may perform it.

| Flow | Step | Port | Who may |
|---|---|---|---|
| 1. First start and setup | read the setup code and the fingerprint of the CA certificate on the host | none | the operator (operating system account) |
| | create the first admin | admin | whoever holds the setup code; without the admin web UI the operator on the command line |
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
| | approve it with an expiry | admin | security admin or admin, never the user who asked |
| 5. Incident response | block a package now | admin | security admin, admin |
| | see who pulled it | admin | security admin, admin |
| | revoke a leaked token | user or admin for one's own, admin for any other | its owner, or an admin |
| 6. Headless operation | write the config file, check it, start or reload | none | the operator (operating system account) |
| | create users and tokens on the command line | none | the operator, as open decision 3 says |
