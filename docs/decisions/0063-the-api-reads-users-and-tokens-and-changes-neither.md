# 0063: The API reads users and tokens and changes neither

## Context

The web UIs let a user create, rotate, and revoke their own tokens and let an admin manage users, machine tokens, and
sessions (`docs/screens/tokens.md`, `docs/screens/users-roles.md`). The local socket does the same for the operator.
`docs/concepts/05-roles-and-auth.md` rules that no token holds `users.write`, `tokens.write`, or `auth.write`, and
that a session cookie is refused on API routes. The question is which of these actions the API offers, and how the
web UI then avoids a path that the API and the socket do not share.

Alternatives considered:

- No route for users, tokens, or sessions. A script cannot find the tokens of a person who leaves, or list machine
  tokens before they expire, and the screens name `listUsers`, an operation without a route.
- Read routes under two new scopes, and no route that changes anything.
- Routes that also create, rotate, and revoke tokens, guarded by a scope. A leaked token could make a new token that
  survives its own revocation, or rotate itself before every expiry and never expire.
- Routes that take the session cookie of the web UI. Each credential would no longer work in one place only, and a
  page of the other port could send requests with the cookie.

## Decision

Decision: the API reads users and tokens and changes neither, because every change to a user, a token, a session, or
the login settings is a decision of a logged-in person or of the operator of the host, and a token that could make
or renew a token would outlive the revocation that is meant to end it.

- `listUsers` and `getUser` need the new scope `users.read`, `listTokens` and `getToken` the new scope `tokens.read`.
  Both belong to the role admin. A machine token can hold them.
- `getMe` returns the token of the request, its scopes, mirrors, and expiry, and the role of its owner now. It needs a
  valid API token and no scope: it answers only about the token that calls.
- No route creates, rotates, or revokes a token, changes a user or a password, lists or ends a session, or changes
  the login settings. Sessions have no route.
- Each of these actions is one operation of the core with its permission check in `auth`. The web UI handler and
  the local socket call that operation; the operation refuses a token as the caller. The web UI therefore has no
  path of its own, and the API has no route that would answer 403 to every token.
- A token value is shown once, in the answer of the web UI or the command that creates or rotates it. The schema
  keeps that shape, `TokenCreated`; no route returns it.

## Consequences

- A script can list tokens near their expiry, the tokens of a user who leaves, and the users with a role, and a
  pipeline can check the scopes and the expiry of its own token.
- A leaked token with `users.read` or `tokens.read` reveals user names, roles, token names, and expiry dates, and no
  secret; with `audit.read` most of this is visible already.
- Revoking a leaked token stays in the web UI and on the local socket. No token gets a scope that only revokes:
  such a token could still cut off every pipeline at once. Incident response on a host without a web UI uses
  `mirror token revoke` on the local socket, which needs a shell on the host and no token.
- Follow-up work: a migration adds `users.read` and `tokens.read` to the scopes a token can hold (table
  `token_scopes`), and `internal/auth` adds both scopes with the role admin. The contract test checks that each
  person-only operation refuses a token.

## Status

Accepted.
