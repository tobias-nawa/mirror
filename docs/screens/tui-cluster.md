# Terminal UI: cluster page

The cluster page of the terminal UI, page 2 ([decision 0035](../decisions/0035-terminal-ui-with-own-code.md)). It
shows the nodes, how many the cluster can lose, and where a change is in force, and it adds and removes nodes. The
rules behind it are in [cluster mode](../concepts/10-cluster-mode.md). Planned: no code exists yet.

| Key | Action | Command |
|---|---|---|
| `a` | add node: write a join code to a file | `mirror cluster add` |
| `r` | remove the selected node, after the name is typed | `mirror cluster remove <node>` |
| `m` | maintenance of the selected node | `mirror cluster maintenance <node>` |
| `p` | open the cluster port; shown only while it is closed | `mirror cluster port open <address>` |
| `d` | detail view: voting, term, confirmation age per node | `mirror cluster status --detail` |
| up, down | select a node | |
| `esc` | close a view | |

- A sign `!` stands at the end of a row only where something is wrong. Color is never the only signal.
- Contact is the time since the last message from that node. Behind is the number of changes the node has not
  applied yet.
- Screen text exists in English and German ([decision 0028](../decisions/0028-web-ui-languages.md)); this page shows
  the English text.

## Single node

```text
mirror-1   mirror 0.6.0                                    2026-12-18 09:14 UTC
 1 status  [2 cluster]  3 updates  4 database  5 certificates  ? help
--------------------------------------------------------------------------------
Nodes          1                    can lose        0 nodes
Cluster port   closed               10477

Node         Kind         State         Version   Contact   Behind
mirror-1     leader       ready         0.6.0     -         0














--------------------------------------------------------------------------------
a add node   p open cluster port   q quit
```

## Three nodes

```text
mirror-1   mirror 0.6.0                                    2026-12-18 09:14 UTC
 1 status  [2 cluster]  3 updates  4 database  5 certificates  ? help
--------------------------------------------------------------------------------
Nodes          3                    can lose        1 node
Cluster port   192.0.2.11:10477
Last change    1042                 in force on     3 of 3 nodes

Node         Kind         State         Version   Contact   Behind
mirror-1     leader       ready         0.6.0     -         0
mirror-2     follower     ready         0.6.0     now       0
mirror-3     follower     ready         0.6.0     now       0











--------------------------------------------------------------------------------
a add node   r remove node   m maintenance   d detail   q quit
```

## Three nodes, one cut off

Three seconds after mirror-3 lost contact, while a change waits for it.

```text
mirror-1   mirror 0.6.0                                 2026-12-18 09:14:01 UTC
 1 status  [2 cluster]  3 updates  4 database  5 certificates  ? help
--------------------------------------------------------------------------------
Nodes          3                    can lose        0 nodes                   !
Cluster port   192.0.2.11:10477
Last change    1043                 in force on     2 of 3 nodes              !
                                    mirror-3 stops  09:14:03.750 at the latest

Node         Kind         State         Version   Contact   Behind
mirror-1     leader       ready         0.6.0     -         0
mirror-2     follower     ready         0.6.0     now       0
mirror-3     follower     unreachable   0.6.0     3 s       1               !










--------------------------------------------------------------------------------
a add node   r remove node   m maintenance   d detail   q quit
```

## Add node

After `a`. The code goes to a file with mode 0600 and never appears on the screen. `s` switches the kind.

```text
mirror-1   mirror 0.6.0                                    2026-12-18 09:14 UTC
 1 status  [2 cluster]  3 updates  4 database  5 certificates  ? help
--------------------------------------------------------------------------------
Add node

Kind           [x] full node    [ ] serve-only
Code file      join.code_















--------------------------------------------------------------------------------
enter write code   s serve-only   esc cancel
```

After `enter`:

```text
mirror-1   mirror 0.6.0                                    2026-12-18 09:14 UTC
 1 status  [2 cluster]  3 updates  4 database  5 certificates  ? help
--------------------------------------------------------------------------------
Add node

Kind           full node
Code file      join.code            mode 0600
Valid until    09:29 UTC            15 min
CA SHA-256     e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855

On the new machine
  mirror cluster join 192.0.2.11:10477 --token-file join.code










--------------------------------------------------------------------------------
esc close
```

## Remove node

After `r` on mirror-3.

```text
mirror-1   mirror 0.6.0                                    2026-12-18 09:45 UTC
 1 status  [2 cluster]  3 updates  4 database  5 certificates  ? help
--------------------------------------------------------------------------------
Remove node

Node           mirror-3
Last contact   2026-12-18 09:13 UTC          32 min
After removal  2 nodes                       can lose 0 nodes

Node name      mirror-3_












--------------------------------------------------------------------------------
enter remove   esc cancel
```
