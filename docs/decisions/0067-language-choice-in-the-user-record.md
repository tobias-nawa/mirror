# 0067: A user's language choice is a field of the user record

## Context

The pages of the two web UIs follow the browser header `Accept-Language`, and a user can choose another language
([decision 0028](0028-web-ui-languages.md)). The choice has to be kept somewhere.

The two web UIs run on two ports of the same host. Browsers do not isolate cookies by port, so a cookie of one port is
sent to the other ([RFC 6265, section 8.5](https://www.rfc-editor.org/rfc/rfc6265.html#section-8.5)). On a port in
plain HTTP mode a cookie cannot have the `__Host-` prefix, and another host of the same domain can set it
([roles and authentication](../concepts/05-roles-and-auth.md#sessions)).

Alternatives considered:

- A cookie of the browser. It works before the login and needs no change of the user record. It holds on one browser
  only, it is one more value from the client on every request, and on a port in plain HTTP mode another host of the
  domain can set it.
- A cookie and a field of the user record. It has the costs of both, and two places can disagree.

## Decision

Decision: a user's language choice is the column `language` of the user record, in the agreed state, because it then
follows the person to every browser and to both web UIs, every change is a command with an audit log entry, and mirror
sets no cookie beyond the session cookies.

- The column is `language TEXT NOT NULL DEFAULT 'browser' CHECK (language IN ('browser', 'en', 'de'))`. The operation
  accepts and stores exactly these values: lower case, no region subtag.
- A user sets their own value on either web UI, with no permission of its own, like their own password. No user sets
  it for another user. The operation is in `service/user`; both web UIs call it through `POST /account/language`.
- A change writes the audit log entry of its own kind, `user.language`, with the old and the new value. A kind of its
  own lets a reader of the audit log filter out language changes from the changes of roles and accounts.
- Before the login, and while the value is `browser`, the header decides. A stored value that the code does not
  accept counts as `browser`; with the check on the column this happens only after a downgrade to a release that no
  longer has the language.

## Consequences

- One migration with the web UIs adds the column and the audit log kind `user.language`. A new language adds its tag
  to the check of the column with a migration.
- The login page and the setup wizard follow the header only; a user's choice shows from the first page after the
  login.
- The terminal UI does not read the field: it takes its language from the environment of the operator (issue #111).
- A language change on one port changes the pages of the other port. It changes no right.
- A session of the user port writes this column of the user record, and each change has its audit log entry.

## Status

Accepted.
