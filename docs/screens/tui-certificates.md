# Terminal UI: certificates page

The CA of mirror, the server certificate it issues, and the certificate files of the operator. Concept:
[operation on the host](../concepts/11-host-operation.md). The TLS modes are in
[decision 0019](../decisions/0019-tls-on-by-default.md) and `docs/use/config-reference.md`.

## All ports in the mode `mirror-ca`

```text
 mirror   1 Status  2 Cluster  3 Updates  4 Database  5 Certs           running
 ------------------------------------------------------------------------------
 Authority                                                     until 2036-12-01
   sha256     e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
   file       /etc/mirror/ca/ca.crt

 Server certificate                                               valid 82 days
   names      mirror.example.com  192.0.2.10  localhost
   until      2027-03-10
   ports      repository  user  admin
 ------------------------------------------------------------------------------
 [mirror-1]                                n renew   1-5 page   ? help   q quit
```

## A port with a certificate of the operator

The admin port uses `tls = "certificate"`. mirror does not renew that file; the operator replaces it and runs
`mirror config reload`.

```text
 Server certificate                                               valid 82 days
   names      mirror.example.com  192.0.2.10  localhost
   until      2027-03-10
   ports      repository  user

 Operator files                                                ! ends in 9 days
 ! admin      until 2026-12-27   /etc/mirror/tls/admin.crt
```

## More names than fit

```text
   names      mirror.example.com  mirror-1.example.com  and 3 more
```

## Rows and keys

| Row or key | Value | Command |
|---|---|---|
| Authority | the end of validity of the CA certificate, its SHA-256 fingerprint, its file | `mirror config ca`, `mirror certs show` |
| Server certificate | the names from `tls.names`, the end of validity, the ports that use it | `mirror certs show` |
| Operator files | per port in the mode `certificate`: the end of validity and the file | `mirror certs show` |
| `n` | issue a new server certificate from the CA now; clients keep the CA certificate | `mirror certs renew` |

The key `n` is shown only when a port uses the mode `mirror-ca`. When a certificate counts as near its end is defined
with the alerts (issue #109).
