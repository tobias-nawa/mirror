# Terminal UI: status page

The first page of the terminal UI: the cluster block, then load, storage, and health of this node. Concept:
[operation on the host](../concepts/11-host-operation.md). The same rows are the output of `mirror status`.

## Single node

```text
 mirror   1 Status  2 Cluster  3 Updates  4 Database  5 Certs           running
 ------------------------------------------------------------------------------
 Cluster  single node                                                     ready
   node       mirror-1
   role       leader
   members    1 of 1

 Load                                                                up 12 days
   requests   212 per minute
   clients    18 connected
   cpu        ###.................   14%

 Storage
   memory     ######..............   1.2 of 4 GB
   cache      ########............   21 of 50 GB
   disk       ##############......   210 GB free

 Health
   upstreams  7 of 7 reachable
   backup     today 03:00
   certs      valid 82 days
 ------------------------------------------------------------------------------
 [mirror-1]                                          1-5 page   ? help   q quit
```

## Follower in a cluster of three

```text
 mirror   1 Status  2 Cluster  3 Updates  4 Database  5 Certs           running
 ------------------------------------------------------------------------------
 Cluster  prod                                                            ready
   node       mirror-2
   role       follower of mirror-1
   members    3 of 3 reachable

 Load                                                                up 12 days
   requests   212 per minute
   clients    18 connected
   cpu        ###.................   14%

 Storage
   memory     ######..............   1.2 of 4 GB
   cache      ########............   21 of 50 GB
   disk       ##############......   210 GB free

 Health
   upstreams  7 of 7 reachable
   backup     today 03:00
   certs      valid 82 days
 ------------------------------------------------------------------------------
 mirror-1  [mirror-2]  mirror-3         <- -> node   1-5 page   ? help   q quit
```

## Cut off from the majority

The node holds no fresh confirmation and answers no package request
([decision 0037](../decisions/0037-a-node-serves-only-with-a-fresh-confirmation.md)). The header and the section
note show the worst state; the rows that are wrong carry `x`.

```text
 mirror     1 Status  2 Cluster  3 Updates  4 Database  5 Certs   x not serving
 ------------------------------------------------------------------------------
 Cluster  prod                                                    x no majority
   node       mirror-2
 x role       none
 x members    1 of 3 reachable

 Load                                                                up 12 days
   requests   0 per minute
   clients    0 connected
   cpu        #...................    2%

 Storage
   memory     ######..............   1.2 of 4 GB
   cache      ########............   21 of 50 GB
   disk       ##############......   210 GB free

 Health
   upstreams  7 of 7 reachable
   backup     today 03:00
   certs      valid 82 days
 ------------------------------------------------------------------------------
 mirror-1  [mirror-2]  mirror-3         <- -> node   1-5 page   ? help   q quit
```

## A warning

A row that needs a person soon carries `!` and the warning color, and so does the note of its section.

```text
 Health                                                                ! backup
   upstreams  7 of 7 reachable
 ! backup     3 days ago
   certs      valid 82 days
```

## mirror is not running

One page, no page keys. The terminal UI asks again every 2 seconds and opens the status page when mirror answers.

```text
 mirror                                                           x not running
 ------------------------------------------------------------------------------
 Socket
   path       /run/mirror/mirror.sock
 x answer     none
   retry      every 2 s
 ------------------------------------------------------------------------------
                                                                ? help   q quit
```

The account may not open the socket. The terminal UI does not ask again.

```text
 mirror                                                             x no access
 ------------------------------------------------------------------------------
 Socket
   path       /run/mirror/mirror.sock
 x access     denied
   group      mirror-operators
 ------------------------------------------------------------------------------
                                                                ? help   q quit
```

The socket folder can be written by another account, or on Windows the pipe belongs to another account than the
folder. The terminal UI sends nothing and does not ask again.

```text
 mirror                                                               x refused
 ------------------------------------------------------------------------------
 Socket
   path       /run/mirror/mirror.sock
 x socket     refused
   reason     folder writable by others
 ------------------------------------------------------------------------------
                                                                ? help   q quit
```

On Windows the row `path` names the socket folder, `C:\ProgramData\mirror\data\run`, whose file `pipe` holds the name of
the pipe.

## Terminal too small

Below 80 by 24 the page shows only the two sizes. It draws the page again when the terminal is large enough.

```text
 mirror
 size     72x20
 needs    80x24
```

## Rows

| Row | Value | Source |
|---|---|---|
| Cluster note | `ready`: this node may serve now (`/readyz`); otherwise the reason | [decision 0040](../decisions/0040-clients-reach-a-cluster-through-a-load-balancer.md) |
| node, role, members | this node, its role, and the reachable members | issue #110 |
| requests, clients | package requests per minute on this node; open client connections | the node |
| cpu, memory | the share of the machine that the mirror process uses | the node |
| cache | the cache against `cache.max_size` | `docs/concepts/09-storage-and-cache.md` |
| disk | free space on the volume of the storage folder | the node |
| upstreams | upstreams that answered their last request | the node |
| backup | the time of the newest backup; `off` when `database.backup_interval` is `"0"` | `mirror backup list` |
| certs | the days until the first server certificate ends | `mirror certs show` |
