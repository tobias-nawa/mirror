# 0070: The list of common and leaked passwords comes from SecLists, cut to 15 to 128 characters

## Context

A new password is compared with a list of common and leaked passwords built into the binary
([the auth concept](../concepts/05-roles-and-auth.md#local-accounts)).
[NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html), section 3.1.1.2, requires a blocklist of
"commonly used, expected, or compromised passwords" and the comparison of the entire password. It also says that
"excessively large blocklists are of little incremental security benefit". mirror refuses every password under 15
characters before it reads the list, so a shorter entry can never match.

The list is a vendored file in the binary. Its license must allow shipping it under MIT, and its origin is pinned
like a dependency.

Alternatives considered, each counted after the filter below:

| Source | Entries | Size |
|---|---|---|
| SecLists `Pwdb_top-10000000.txt` | 121,871 | 2.10 MB |
| the first 1,000,000 lines of the same file | about 5,300 | 94 KB |
| the same file and SecLists `xato-net-10-million-passwords.txt` | about 256,000 | 4.5 MB |
| SecLists `rockyou.txt` | about 397,000 | 7.1 MB |
| An online breach service, asked at each password change | no limit | none |

An online service sends a part of the password hash out of the network, and when it cannot be reached the change
has to fail closed. A probabilistic filter refuses some passwords that are on no list.

## Decision

Decision: the list is `Passwords/Common-Credentials/Pwdb_top-10000000.txt` of
[SecLists](https://github.com/danielmiessler/SecLists), cut to the entries of 15 to 128 printable ASCII characters,
lowercase, sorted, and committed as `internal/auth/common-passwords.txt`, because SecLists is under the MIT license,
the file ranks passwords from many breaches by frequency, and the cut list is 2.10 MB.

| Item | Value |
|---|---|
| Source | <https://github.com/danielmiessler/SecLists/blob/3b393777c83b410f997f1d8033b66a96716566e9/Passwords/Common-Credentials/Pwdb_top-10000000.txt> |
| Source SHA-256 | `18dc49ca32b62455a61e3398f4ab9f93eb700ff142fa0d4b9fd11a727f3b80e4` |
| License | MIT, `LICENSE` at the same commit, SHA-256 `3dbdc93d5f8829de0941744841730a09c106d0732e5ae0e98ca1d77be7ded66c`, copyright 2018 Daniel Miessler |
| Generated file | `internal/auth/common-passwords.txt`, 121,871 entries, 2,104,334 bytes |
| Generated file SHA-256 | `d89fb4b85317f06aa3c4eaf2c090e77709be9f594967c684011f71cb9679a0d8`, pinned in `internal/auth/blocklist.go` |

The filter, in order:

1. Remove CR characters.
2. Keep a line of 15 to 128 characters, each a printable ASCII character or the space. 49 lines of that length with
   other characters are dropped, because repository files are ASCII.
3. Turn `A` to `Z` into lower case.
4. Drop a line that holds `@` followed by a domain of dot-separated labels that ends in 2 or more letters, or a
   private IPv4 address (the pattern of the gate `private`). An email address in a leak is personal data. This
   drops 196 lines.
5. Drop a line of 13 to 19 digits that passes the Luhn check: the form of a payment card number, and of a 15-digit
   IMEI. This drops 358 lines.
6. Sort by byte and remove duplicates.

The steps, with GNU grep, GNU awk, and GNU coreutils:

```sh
export LC_ALL=C
curl -fsSLO https://raw.githubusercontent.com/danielmiessler/SecLists/3b393777c83b410f997f1d8033b66a96716566e9/Passwords/Common-Credentials/Pwdb_top-10000000.txt
sha256sum Pwdb_top-10000000.txt
tr -d '\r' < Pwdb_top-10000000.txt \
  | grep -a -x -E '[ -~]{15,128}' \
  | tr 'A-Z' 'a-z' \
  | grep -v -E '@[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}|\b(10\.[0-9]{1,3}|192\.168|172\.(1[6-9]|2[0-9]|3[01]))\.[0-9]{1,3}\.[0-9]{1,3}\b' \
  | awk '!/^[0-9]+$/ || length($0) < 13 || length($0) > 19 { print; next }
      { s = 0; n = length($0)
        for (i = n; i >= 1; i--) { d = substr($0, i, 1) + 0; if ((n - i) % 2 == 1) { d *= 2; if (d > 9) d -= 9 }; s += d }
        if (s % 10 != 0) print }' \
  | sort -u > internal/auth/common-passwords.txt
sha256sum internal/auth/common-passwords.txt
```

mirror lowercases the new password, ignoring case (Go `strings.ToLower`) as the user name rule does, and searches
the sorted file in place by binary search. The build and the
running server never download the list.

## Consequences

- The binary grows by 2.11 MB (2,106,038 bytes on linux/amd64) once it links the password check.
- A changed list needs a new record with its source, filter, and SHA-256, and a new pin in code. A test fails when
  the file and the pin differ, and a second test checks that every line is lowercase, sorted, 15 to 128
  characters, and free of the forms that steps 4 and 5 drop.
- A password that differs from an entry only in case is refused.
- Go `strings.ToLower` maps a few characters outside ASCII to ASCII letters, such as U+212A (Kelvin sign) to `k`
  and U+0130 (capital I with dot above) to `i`, so a password with such a character can match an entry. The
  stricter result is accepted.
- `docs/contribute/licenses.md` lists the file, and `REUSE.toml` names its copyright and license.

## Status

Accepted.
