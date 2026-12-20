# 0058: The serving rule has fixed bounds for the confirmation age, the leader's wait, and the clocks

## Context

A node answers package requests only while it holds a confirmation of the leader that is at most 5 seconds old by
default ([decision 0037](0037-a-node-serves-only-with-a-fresh-confirmation.md)). An operator can set the age, down to
0. The leader reports a change as in force on every node once no node can still decide without it. Decision 0037 named
no upper limit for the age, did not say how the leader computes the wait, and did not say which clocks measure the age.

Every node also decides with its own wall clock: the cooldown and the age of a publish time, the expiry of tokens,
exemptions, and releases, the age and idle time of a session, the 15 minutes of a join code, and the validity of
certificates. Two nodes whose clocks differ decide the same request differently.

Alternatives considered:

- No upper limit for the age. A site with slow links could raise it. A cut-off node then acts on old state, such as
  without a block or with a revoked token, for as long as the age.
- The factor of the leader's wait as a setting. An operator could lower it, and the leader would then report a change
  in force while a cut-off node still decides without it.
- The wait counted from the last question of each node. It misses questions that the leader received and answered
  later, and confirmations given before the age was lowered.
- The age measured on the monotonic clock of Go alone. It stops while the machine is asleep on Linux and macOS
  ([`clock_gettime(2)`](https://man7.org/linux/man-pages/man2/clock_gettime.2.html)), so a resumed machine serves
  from old state.
- No check of the wall clocks. Each node relies on its time service alone.

## Decision

Decision: the confirmation age is at most 30 seconds, the leader's wait is 1.25 times the largest age that an
outstanding confirmation could carry, counted from the commit, the age is the largest of three clocks, and a node
whose wall clock differs from the leader's by more than 10 seconds stops serving, because each of these bounds the
time in which a node decides with old state or another time, and no setting may widen them past what the model check
covers.

- `cluster.confirmation_age` accepts `"0"`, or from 4 times `cluster.election_timeout` plus 1 second to `"30s"`: a
  confirmation outlasts two of the longest election timeouts and 1 second for messages and disk sync. Another value
  stops the start and a reload, and the admin API refuses it.
- The leader reports command i in force on every node when each serving node applied it, or when 1.25 times the
  largest age that was in force during the 37.5 seconds before the commit of i has passed since that commit. A leader
  elected less than 37.5 seconds ago assumes 30 seconds. The factor is fixed and covers clocks that run at rates up to
  25% apart.
- The age is the largest elapsed time on the monotonic clock of Go, the wall clock, and a clock that counts sleep:
  `CLOCK_BOOTTIME` on Linux, `CLOCK_MONOTONIC` on macOS
  ([`clock_gettime(3)`](https://github.com/apple-oss-distributions/Libc/blob/main/gen/clock_gettime.3)), and
  [`QueryInterruptTime`](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-queryinterrupttime)
  on Windows.
- The leader sends its wall clock time in every confirmation. A difference above 1 second raises `clock-skew` as a
  warning; above 10 seconds the node serves nothing and the alert is critical.
- A node asks with its answer to every heartbeat, so its confirmation is renewed every heartbeat.

## Consequences

- A cut-off node acts on old state for at most about 37.5 seconds, and for at most about 6.25 seconds with the
  default. A change is reported in force at most 6.25 seconds after its commit with the default, and 37.5 seconds
  after an election.
- Two nodes decide with times at most 10 seconds apart. Every node needs a time service.
- Sites whose links need more than 30 seconds without contact are not served by one cluster across those links.
- A virtual machine that the hypervisor pauses can miss the pause on every clock of the guest until its wall clock is
  corrected; its next confirmation then shows the difference.
- The clock that counts sleep is read through `golang.org/x/sys` ([decision 0025](0025-windows-acl-with-x-sys.md)).
  On Linux and macOS that is `golang.org/x/sys/unix`, outside the files that the gate allows today; the gate rule
  changes with the code.
- `docs/concepts/03-security-defaults.md` names the range of the age and the clock bound.

## Status

Accepted.
