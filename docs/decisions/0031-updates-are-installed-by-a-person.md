# 0031: mirror reports a new version, and a person installs it

## Context

A new version of mirror is published as a signed release. Every package request of a team goes through mirror, so
a restart at an unplanned moment stops builds, and new code in that place should start to run because someone
decided it.

Alternatives considered:

- mirror installs a new version by itself. Less work for the operator, but mirror restarts in the middle of running
  builds, and the service would need the right to replace its own program. A service that was taken over could then
  put another program in its place.

## Decision

Decision: mirror checks for a new version and reports it, and a person installs it with a command, because the
moment of a restart and the step to new code stay with the operator, and the service never needs the right to
replace itself.

- The running mirror asks for the signed release information once a day and shows the result on the admin
  dashboard, as an alert, and in the log. The check can be turned off.
- The command that installs runs with the rights of the person who starts it, never as a step of the running
  service.
- An operator who wants unattended updates lets the operating system run that command on a schedule.

## Consequences

- An installation stays on an old version until someone acts. The alert is what keeps that visible.
- The command verifies the release before it changes anything, keeps the old version, and goes back to it when the
  new one does not start. The concept document for updates defines these steps.
- A new version can change the database ([decision 0030](0030-migrations-at-start-after-a-backup.md)). Going back
  after an update restores the backup that was written before the migration.

## Status

Accepted.
