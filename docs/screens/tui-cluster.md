# Terminal UI: cluster page

The cluster page of the terminal UI, page 2 ([decision 0035](../decisions/0035-terminal-ui-with-own-code.md)). It
shows the nodes, how many the cluster can lose, and where a change is in force, and it adds and removes nodes. The
rules behind it are in [cluster mode](../concepts/10-cluster-mode.md). Planned: no code exists yet.

| Key | Action | Command |
|---|---|---|
| `a` | add node: write a join code to a file | `mirror cluster add --output <file>` |
| `r` | remove the selected node, after the name is typed | `mirror cluster remove <node>` |
| `j` | approve the waiting join by typing the fingerprint that the new machine printed; shown only while a join waits | `mirror cluster approve <fingerprint>` |
| `v` | give the vote of the selected failed voting node to a standby, after the name is typed; shown only then | `mirror cluster replace <node>` |
| `p` | open the cluster port; shown only while it is closed | `mirror cluster port open <address>` |
| `i` | detail view: voting, term, confirmation age per node | `mirror cluster status --detail` |
| up, down, left, right | select a node | |
| `esc` | close a view | |

- The frame, the signs, and the colors are those of every page of the terminal UI (issue #111). A sign stands in
  column 2 only next to a row that is wrong: `x` for an error, `!` for a warning. Color is never the only signal.
- The selected node row is drawn inverse. Every node is a row of this page, so the footer shows the action keys in
  place of the node list, and the arrow keys select the node.
- A drain has no key: it stops the process that the terminal UI talks to. It is the command `mirror drain` on the
  host of the node.
- A node row shows the name, the kind, the state, and the release. A node that has not applied every change shows
  how many it lacks in place of the release.
- Screen text exists in English and German ([decision 0028](../decisions/0028-web-ui-languages.md)); this page shows
  the English text.

## Single node

```text
 mirror   1 Status  2 Cluster  3 Updates  4 Database  5 Certs           running
 ------------------------------------------------------------------------------
 Cluster  single node                                                     ready
   can lose   0 nodes
   port       closed                10477
   changes    1042                  in force on 1 of 1

 Nodes
   mirror-1   leader                ready                 0.6.0
 ------------------------------------------------------------------------------
 a add node   p open port                            1-5 page   ? help   q quit
```

## Three nodes

```text
 mirror   1 Status  2 Cluster  3 Updates  4 Database  5 Certs           running
 ------------------------------------------------------------------------------
 Cluster  mirror.example.com                                              ready
   can lose   1 node
   port       192.0.2.11            10477
   changes    1042                  in force on 3 of 3

 Nodes
   mirror-1   leader                ready                 0.6.0
   mirror-2   follower              ready                 0.6.0
   mirror-3   follower              ready                 0.6.0
 ------------------------------------------------------------------------------
 a add   r remove   i detail                         1-5 page   ? help   q quit
```

## Three nodes, one cut off

Three seconds after mirror-3 lost contact, while a change waits for it.

```text
 mirror   1 Status  2 Cluster  3 Updates  4 Database  5 Certs   x 1 unreachable
 ------------------------------------------------------------------------------
 Cluster  mirror.example.com                                    x 1 unreachable
 ! can lose   0 nodes
   port       192.0.2.11            10477
 ! changes    1043                  in force on 2 of 3
              mirror-3 stops by 09:14:06.750

 Nodes
   mirror-1   leader                ready                 0.6.0
   mirror-2   follower              ready                 0.6.0
 x mirror-3   follower              no contact 3 s        1 behind
 ------------------------------------------------------------------------------
 a add   r remove   i detail                         1-5 page   ? help   q quit
```

## Add node

After `a`. The code goes to a new file with mode 0600 and never appears on the screen. `s` switches the kind.

```text
 mirror   1 Status  2 Cluster  3 Updates  4 Database  5 Certs           running
 ------------------------------------------------------------------------------
 Add node
   kind       [x] full node         [ ] serve-only
   code file  join.code_
 ------------------------------------------------------------------------------
 enter write code   s serve-only   esc cancel
```

After `enter`:

```text
 mirror   1 Status  2 Cluster  3 Updates  4 Database  5 Certs           running
 ------------------------------------------------------------------------------
 Add node
   kind       full node
   code file  join.code             mode 0600
   expires    09:29 UTC             in 15 min

 On the new machine
   mirror cluster join 192.0.2.11:10477 --code-file join.code

 CA SHA-256
   e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
 ------------------------------------------------------------------------------
 esc close
```

## Remove node

After `r` on mirror-3.

```text
 mirror   1 Status  2 Cluster  3 Updates  4 Database  5 Certs           running
 ------------------------------------------------------------------------------
 Remove node
   node       mirror-3              no contact 32 min
   after      2 nodes               can lose 0 nodes

 Type the node name
   name       mirror-3_
 ------------------------------------------------------------------------------
 enter remove   esc cancel
```

## Replace a vote

After `v` on mirror-3, in a cluster of four full nodes whose voting node mirror-3 failed.

```text
 mirror   1 Status  2 Cluster  3 Updates  4 Database  5 Certs      ! can lose 0
 ------------------------------------------------------------------------------
 Replace vote
   failed     mirror-3              no contact 42 min
   vote to    mirror-4              standby, ready
   after      can lose 1 node

 Type the node name
   name       mirror-3_
 ------------------------------------------------------------------------------
 enter replace   esc cancel
```

## Approve a join

After `j`, while the new machine waits. The page never shows the fingerprint of the waiting node: the operator reads
it off the terminal of the new machine and types all 64 characters. `result` stays empty until 64 characters are
typed, then shows `matches the waiting join` or `no match`. `enter` approves only on a match. `mirror cluster approve`
writes a value that matches no waiting join to the audit log, and the join keeps waiting.

```text
 mirror   1 Status  2 Cluster  3 Updates  4 Database  5 Certs           running
 ------------------------------------------------------------------------------
 Approve join
   waiting    1 join                code used 09:16 UTC
   kind       full node
   names      mirror-4.example.com  192.0.2.14
   expires    09:31 UTC             in 15 min

 Type the fingerprint that the new machine printed
   9f2c41d07a3b5e18c6d2f0a47b93e15c28d64f0a1b7e3c95d40f2a6b8e1c7d35_
   result     matches the waiting join
 ------------------------------------------------------------------------------
 enter approve   esc cancel
```
