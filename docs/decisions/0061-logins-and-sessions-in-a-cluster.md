# 0061: In a cluster, the leader counts failed logins, and nodes share the last use of sessions

## Context

After 5 failed logins in a row for one account, the wait before the next try doubles from 30 seconds up to 1 hour,
and after 100 the password is disabled. A session ends after `auth.idle_timeout` without a request
(`docs/concepts/05-roles-and-auth.md`). Both counts are node state: the failed logins and the last use of a session
(table `session_last_seen`) change on every request and do not go through the log of commands. In a cluster a load
balancer sends the requests of one browser or one attacker to several nodes.

Alternatives considered:

- Each node counts and judges on its own. An attacker gets one series of tries per node, five series with five nodes.
  A browser whose requests reach several nodes is logged out early by a node that has not seen it for a while.
- Every failed login and every last use goes through the log. Exact on every node. Every request of a web UI becomes
  a write on a majority, and an attacker who sends failed logins fills the log.
- The leader counts failed logins, and the nodes share last uses outside the log.

## Decision

Decision: every login reaches the leader, which counts failed logins for the whole cluster, and every 60 seconds each
node asks the others how long ago they saw the last request of each session, because one count then holds for every
node, and the idle timeout holds without a write to the log for every request.

- A login is a write: it creates a session, so it reaches the leader anyway. The leader keeps the counts and the waits
  in memory. The 100th failure in a row disables the password by a command, and that stays.
- A new leader starts the counts at zero. More than 3 changes of the leader in 1 hour raise `leader-unstable`.
- A node answers with ages measured on its own monotonic clock, and the asking node counts each age back from the
  moment it asked. A shared last use is then never later than the true one, and clocks need not be set alike.
- A node ends a session for idle time by the newest last use it knows. The same exchange carries the last use of
  tokens, which the screens show.

## Consequences

- No session outlives `auth.idle_timeout`. A browser that moves between nodes can be logged out up to about 1 minute
  early.
- A leader change gives an attacker a new series of tries; it is rare, and it raises an alert when it repeats.
- The idle timeout of a node that is cut off counts only its own requests, which ends sessions early and never late.
- A node that was taken over can report false ages and keep a session alive on the other nodes, at most until
  `auth.max_session_age`, which the session record holds.

## Status

Accepted.
