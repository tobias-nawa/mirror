# GitHub settings

Most rules of this repository live in files under `.github/`. A few exist only as settings of the repository on
GitHub. `scripts/github-setup.sh` holds those, so they are written down, reviewed like code, and can be applied again.

```sh
scripts/github-setup.sh OWNER/REPO           # reads every setting, prints ok or DIFFERS, changes nothing
scripts/github-setup.sh OWNER/REPO --apply   # sets them, then reads them back; needs an admin login in gh
```

The script needs `gh` and `jq`. It uses only settings that are free for public repositories.

## Rulesets

A ruleset is a set of rules GitHub enforces on a branch or on tags. None of the three has a bypass for `main` or for
changing a tag: the rules hold for admins too. To change a rule, change the script in a pull request and apply it.

| Ruleset | Rule | Why |
|---|---|---|
| `main` | changes only through a pull request, squash merge only | every change is reviewed and checked; one commit per pull request |
| `main` | required checks `check-ok` and `pr-meta-ok`; the branch need not be up to date | the gates, tests on three operating systems, and the title and text checks passed on the pull request. An up-to-date rule would send every open pull request back into CI after each merge; the check run on each push to `main` tests the merged combination instead, and a failure there is fixed on `main` at once |
| `main` | CodeQL finds no error and no security alert of level high or above | a known vulnerability class does not reach `main` |
| `main` | review threads resolved | an open question blocks the merge |
| `main` | no force push, no deletion, linear history | the history of `main` cannot be rewritten |
| `release tags: create` | only an admin creates a tag `v*` | a release is a maintainer decision |
| `release tags: frozen` | nobody moves or deletes a tag `v*` | a release that people verified by its tag must not change |

Approving reviews are set to 0 while there is one maintainer, because nobody can approve their own pull request. Set
`REQUIRED_APPROVALS=1` when a second maintainer joins; the review of the code owner becomes mandatory with it.

## Other settings

| Setting | Why |
|---|---|
| Squash merge only; the pull request title and text become the commit | the title is checked as a Conventional Commit, and the text carries the `AI use:` line and the rights statement into the history |
| Branch deleted after merge; auto-merge and branch update allowed | no stale branches; a pull request can be brought up to date with one click |
| Issues and discussions on, wiki and projects off | documentation lives in the repository, where it is reviewed |
| Secret scanning with push protection | a push that contains a known kind of secret is refused |
| Dependabot alerts and security updates | a vulnerable dependency opens an alert and a pull request |
| Private vulnerability reporting | [SECURITY.md](../../SECURITY.md) sends reporters there |
| Immutable releases | a published release and its files cannot be changed |
| Actions must be pinned to a full commit SHA | a tag can be moved to other code; the gate `deps` checks the same in the files |
| Default workflow token only reads; workflows cannot approve pull requests | a workflow gets a write permission only where its file asks for one |
| A maintainer approves workflow runs of every outside contributor | code from outside does not run on the runners unseen |
| Labels equal `.github/labels.tsv` | one reviewed list; `labels.yml` applies it on every change |

## What the API did not switch on

Secret scanning for non-provider patterns and validity checks stay `disabled` when set through the API on this
repository. They are not in the script. If the settings page offers them (Settings, Advanced Security), switch them
on by hand.

## Check by hand

The script cannot see these. Look once after the first run, and again after a change.

1. Settings, Rules, Rulesets: `release tags: create` shows "Repository admin" in its bypass list. The script sets the
   role by its number, which GitHub does not document.
2. Settings, Rules, Rulesets: `main` and `release tags: frozen` show an empty bypass list.
3. Settings, Advanced Security: code scanning shows the CodeQL workflow as "Advanced" setup, not "Default".
4. Settings, Collaborators: only maintainers have write access.

## First day of a new repository or fork

1. Push `main` once, so the workflows exist and have run: the ruleset requires checks that must have reported.
2. Run `scripts/github-setup.sh OWNER/REPO` and read what differs.
3. Run it with `--apply`.
4. Run it without `--apply` again: every line says `ok`.
5. Go through "Check by hand" above.
6. Open a test pull request with a wrong title: `pr-meta-ok` fails and the merge is blocked.
