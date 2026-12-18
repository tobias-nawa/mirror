# Terminal UI: help page

The keys, the commands, and the terms of the page from which `?` was pressed. Concept:
[operation on the host](../concepts/11-host-operation.md). `esc` goes back to that page.

## Opened from the database page

```text
 mirror   1 Status  2 Cluster  3 Updates  4 Database  5 Certs           running
 ------------------------------------------------------------------------------
 Help  Database

 Keys
   b          back up now
   1-5        page
   esc        back

 Commands
   b          mirror backup create
   page       mirror database status, mirror backup list
   restore    mirror backup restore, with mirror stopped

 Terms
   schema     number of the newest database migration
   backup     copy of the database, encrypted with its key
   kept       backups on disk next to the database
 ------------------------------------------------------------------------------
 [mirror-1]                                        1-5 page   esc back   q quit
```

## Opened from the status page

```text
 Help  Status

 Keys
   1-5        page
   <- ->      node
   esc        back

 Commands
   page       mirror status
   json       mirror status --json

 Terms
   leader     node that orders every change of the cluster
   follower   node that applies the changes of the leader
   ready      this node may answer package requests now
```

## Rules

- Each page has one help page. It lists only the keys that act on that page.
- Every action key has its command in the section "Commands", so an operator can script what the page does.
- A term is explained in a few words, at most three per section. Longer explanations are in the documentation.
- The help text is translated like every page; the commands are not.
