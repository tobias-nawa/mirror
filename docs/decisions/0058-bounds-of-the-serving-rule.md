# 0058: The serving rule has fixed bounds for the confirmation age, the leader's wait, and the clocks

## Context

A node answers package requests only while it holds a confirmation of the leader that is at most 5 seconds old by
default ([decision 0037](0037-a-node-serves-only-with-a-fresh-confirmation.md)). An operator can set the age. The
leader reports a change as in force on every node once no node can still decide without it. Decision 0037 named
no upper limit for the age, did not say how the leader computes the wait, and did not say which clocks measure the age.

Every node also decides with its own wall clock: the cooldown and the age of a publish time, the expiry of tokens,
exemptions, and releases, the age and idle time of a session, the 15 minutes of a join code, and the validity of
certificates. Two nodes whose clocks differ decide the same request differently.

Alternatives considered:

- An age of 0, a question for every batch of requests. It looks strictest, but a node then serves a batch on an answer
  of any delay, and the bound for a late answer would depend on the network.
- No upper limit for the age. A site with slow links could raise it. A cut-off node then acts on old state, such as
  without a block or with a revoked token, for as long as the age.
- The factor of the leader's wait as a setting. An operator could lower it, and the leader would then report a change
  in force while a cut-off node still decides without it.
- The wait from the ages of the confirmations sent before the commit. It misses an answer sent after the commit to a
  question received before it, and questions still pending, which carry the age of an earlier index.
- The wait counted from the last question of each node. It misses questions that the leader received and answered
  later, and confirmations given before the age was lowered.
- The age measured on the monotonic clock of Go alone. It stops while the machine is asleep on Linux and macOS
  ([`clock_gettime(2)`](https://man7.org/linux/man-pages/man2/clock_gettime.2.html)), so a resumed machine serves
  from old state.
- No check of the wall clocks. Each node relies on its time service alone.
- The leader's wall clock as the reference. A leader with a wrong clock stops every correct node from serving.
- The median of the wall clocks of the voting nodes as the reference. One wrong clock cannot move it while a majority
  of the voting nodes has a correct clock; with fewer than 3 voting nodes there is no such majority.

## Decision

Decision: the confirmation age is at least 4 times the election timeout plus 1 second and at most 30 seconds, each
confirmation carries its age, the leader's wait is 1.25 times the highest age in force at any index of the 37.5 seconds
before the commit, counted from the commit, the age is the largest of three clocks, and a node whose wall clock differs from the median of
the voting nodes by more than 10 seconds stops serving, because each of these bounds the
time in which a node decides with old state or another time, and no setting may widen them past what the model check
covers.

- `cluster.confirmation_age` accepts from 4 times `cluster.election_timeout` plus 1 second to `"30s"`: a
  confirmation outlasts two of the longest election timeouts and 1 second for messages and disk sync. No value turns
  the rule off. The two settings are checked together, with the values in force after the change: by
  `mirror config check`, at a start, at a reload, and by the admin API, which checks a change of both in one request
  with both new values. A value that breaks the bound stops the start, changes nothing at a reload, and is refused by
  the admin API.
- A confirmation names the commit index the leader had when it received the question and carries the age in force at
  that index. The node serves with that age. It drops an answer that arrives when its question is already as old as
  the carried age, so a late answer shortens the time the node serves and never lengthens it.
- The leader reports command i in force on every node when each serving node applied it, or when 1.25 times the wait
  age has passed since the commit of i. The wait age is the highest age in force at any index from the last one
  committed 37.5 seconds before the commit of i up to i-1. It covers confirmations sent before the commit, answers
  sent after it, and questions still pending, since each of them carries the age of an index below i. Example: the
  age rises from 5 to 30 seconds at index j, a question arrives at j, i commits, and the answer goes out after the
  commit with 30 seconds; the wait age is 30 seconds, not 5. A leader elected less than 37.5 seconds ago assumes 30 seconds. The factor is fixed and covers clocks that
  run at rates up to 25% apart.
- The age is the largest elapsed time on the monotonic clock of Go, the wall clock, and a clock that counts sleep:
  `CLOCK_BOOTTIME` on Linux, `CLOCK_MONOTONIC` on macOS
  ([`clock_gettime(3)`](https://github.com/apple-oss-distributions/Libc/blob/main/gen/clock_gettime.3)), and
  `GetTickCount64` on Windows, which Microsoft names for elapsed time that includes sleep and hibernation
  ([interrupt time](https://learn.microsoft.com/en-us/windows/win32/sysinfo/interrupt-time)). Its steps of 10 to 16
  milliseconds are small against an age of seconds.
- Every answer to a heartbeat carries the wall clock time of the node. With 3 or more voting nodes the reference is
  the median of the wall clocks of the voting nodes; with fewer, the leader's clock, and `clock-skew` says that no
  majority can check it. The leader sends its time and its own difference to the reference in every confirmation.
- A difference to the reference above 1 second raises `clock-skew` as a warning; above 10 seconds the node serves
  nothing and the alert is critical. A leader that far off hands over its leadership, and a node that far off starts
  no election.
- A node asks with its answer to every heartbeat, so its confirmation is renewed every heartbeat.

## Consequences

- A cut-off node acts on old state for at most about 37.5 seconds, and for at most about 6.25 seconds with the
  default. The shortest age is 3 seconds, with an election timeout of 500 milliseconds. A change is reported in force at most 6.25 seconds after its commit with the default, and 37.5 seconds
  after an election.
- Two nodes decide with times at most 20 seconds apart, each at most 10 seconds from the reference. Every node needs
  a time service. A cluster with fewer than 3 voting nodes depends on the clock of its leader.
- Sites whose links need more than 30 seconds without contact are not served by one cluster across those links.
- A virtual machine that the hypervisor pauses can miss the pause on every clock of the guest until its wall clock is
  corrected; its next confirmation then shows the difference.
- The clock that counts sleep is read through `golang.org/x/sys` ([decision 0025](0025-windows-acl-with-x-sys.md)).
  On Linux and macOS that is `golang.org/x/sys/unix`, outside the files that the gate allows today; the gate rule
  changes with the code.
- `docs/concepts/03-security-defaults.md` names the range of the age and the clock bound.

## Status

Accepted.
