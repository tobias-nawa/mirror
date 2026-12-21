# OCI images

How mirror serves container images: the routes, how a pull maps to the policy model, what happens when a tag moves,
how mirror reaches a registry that asks for a token, and how each client is set up.

Planned design: issue [#36](https://github.com/tobias-nawa/mirror/issues/36). The terms are defined in
`docs/concepts/01-overview.md`.

## Routes

An OCI client always starts at `/v2/` of a host, so an OCI mirror is the first path segment after `/v2/` on the
repository port ([decision 0079](../decisions/0079-oci-mirrors-under-v2.md)). The routes follow the
[OCI distribution specification](https://github.com/opencontainers/distribution-spec/blob/main/spec.md):

| Route | Methods | Answer |
|---|---|---|
| `/v2/` | GET, HEAD | `200` for a valid token; `401` with `WWW-Authenticate: Basic realm="mirror"` otherwise |
| `/v2/<mirror>/<repository>/manifests/<tag or digest>` | GET, HEAD | the manifest, with `Content-Type` and `Docker-Content-Digest` |
| `/v2/<mirror>/<repository>/blobs/<digest>` | GET, HEAD | the blob, with `Docker-Content-Digest` |
| `/v2/<mirror>/<repository>/tags/list` | GET | the tag list of the upstream, a page at a time with `n` and `last` |
| `/v2/<mirror>/<repository>/referrers/<digest>` | GET | the referrers of the digest, such as signatures and attestations |

- Only pulls exist: a push, a delete, and `/v2/_catalog` answer `405` or `404`.
- The repository name and the tag follow the grammar of the specification. A digest is `sha256:` and 64 lower-case
  hex digits; another algorithm is refused, because mirror cannot check it.
- A tag list takes `n`, a number from 1 to 10000, and `last`, a tag; any other query is refused. When the upstream
  names a next page in its `Link` header, mirror sends a `Link` header with the same `n` and `last` on the path of
  the request, so the client asks mirror for the next page, never the upstream.
- An error answers with the error body of the specification, `{"errors": [{"code": ..., "message": ...}]}`, with
  the reason code of mirror in the message.
- `types.oci.default_mirror` names the OCI mirror of a client that knows only a host, such as the Docker daemon. It
  is empty by default. When it is set, a path whose first segment is no OCI mirror goes to it with the whole path as
  the repository. A mirror name wins over a repository of the same first segment. So a new OCI mirror named like
  the first segment of such a repository, such as `library`, takes those paths over from the default mirror: the
  audit log entry of its creation names the default mirror in the note `takes_paths_of_default_mirror`, and mirror
  logs a warning.
- Without a valid token, every path below `/v2/` answers `401` with the Basic challenge, also one that names no
  mirror, so the answer lists no mirror names. Only a caller with a valid token gets `404` for such a path.

## A pull in the policy model

The package is the repository, and the version is a tag or a digest
([the policy model](04-policy-model.md)). The checks of a name, the private namespaces, and the deny and allow
entries work as for every other type. The malware feed has no OCI ecosystem, so check 3 passes. OCI images have no
publish time, so the walk ends after check 4.

- A blob or a manifest by digest is content-addressed. mirror fetches it by digest, computes the sha256 of the bytes,
  and serves it only when it matches the digest, as rule 1 of `AGENTS.md` asks. The digest is its hash record.
- A manifest by tag is metadata. mirror asks the upstream which digest the tag points to with a `HEAD` request,
  which Docker Hub does not count as a pull ([usage and limits](https://docs.docker.com/docker-hub/usage/pulls/)),
  decides which digest the tag serves (see below), and then serves the manifest of that digest from the cache or by
  digest from the upstream. The policy decides the tag as a version first, so a deny entry on a tag blocks it.
- The media type of a manifest comes from its `mediaType` field. An OCI image manifest, an OCI image index, a Docker
  image manifest (schema 2), and a Docker manifest list are served; any other media type is refused. Every manifest
  request to the upstream names these four types in `Accept`, because a registry may refuse a manifest whose type the
  request does not accept. For a tag, the `Content-Type` of the `HEAD` answer must be one of these types, or the tag
  is refused. For a manifest by digest, the bytes match the digest, so their own field is the type: mirror reads the
  verified bytes, at most 4 MiB, the size the specification asks every registry to accept, and takes the media type
  from them before it sends any header; a larger manifest is refused with `size-limit`, and one without a served
  media type with `download-invalid`.
- A blob that the upstream answers with a redirect to another host is fetched from that host only when it is in the
  file hosts of the upstream ([decision 0045](../decisions/0045-file-hosts-of-an-upstream.md)), without the
  credentials of the upstream.
- Signatures and attestations are manifests and blobs too. They go through mirror unchanged, so a client verifies
  them as it would against the upstream. The referrers route passes the index of the upstream through; when the
  upstream has no referrers API, the client falls back to the tag scheme of the specification, which is a tag pull.

## When a tag moves

mirror records the digest of a tag when it first sees the tag and serves it
([decision 0081](../decisions/0081-oci-tag-moves-wait-for-the-cooldown.md)).

1. The upstream answers a tag with a digest that mirror has not seen for this tag. mirror pins the time it first saw
   it, writes the audit log entry `tag.move` with both digests, and raises the alert `tag-moved`.
2. Until the new digest has been seen for the cooldown (`policy.cooldown`, 3 days by default), the tag answers with
   the digest it served before. A pull of the new digest by digest is served at once: the client names the content.
3. After the cooldown, the tag answers with the new digest.
4. An exemption on the new digest, approved under the rules of every exemption, ends the wait early. An exemption
   names the digest, not the tag, so it never accepts a later move to other content.
5. With dry run on, a move is served at once, and stays served after the dry run ends.
6. When the upstream points the tag back to the digest it serves, nothing waits any more. A move to a third digest
   during the wait starts it again.

Each move writes the audit log entry `tag.move` with the code `tag-moved` when mirror first sees it, and a second
one when the tag serves the new digest, with the reason as its code: `ok` after the cooldown, `exemption`, or
`dry-run`. An upstream whose replicas disagree can point a tag back and forth on every other pull: the wait starts
again each time, but a move to the same new digest writes the `tag-moved` entry at most once a day. A tag that
mirror sees for the first time is served at once. The entry `package.serve` of a pull by tag names the digest it
served and carries the tag in the note `tag`. The alerts of one mirror fold into one until
a person acknowledges it, so the tags of official images that move every day do not flood the alerts.

## Upstreams that ask for a token

A registry such as Docker Hub answers `401` with a Bearer challenge that names a token server
([token authentication](https://distribution.github.io/distribution/spec/auth/token/)). mirror then asks the token
server for a pull token of the repository and retries. The token server is input of the upstream, so mirror asks
only a token server that the adapter names for a known upstream, such as `auth.docker.io` for Docker Hub, or that
the operator lists in `mirrors.<name>.upstream_token_servers`, over `https`. Any other token server fails closed with
`upstream-unavailable` and a log line that names the host.

- A token server gets no credential by default: mirror asks it for an anonymous token. It gets one only when the
  config names a credential for that token server explicitly. The credentials of the upstream never go to it on
  their own, also when the token server is on the host of the upstream.
- mirror asks only for the scope `repository:<repository>:pull` of the repository it fetches. A challenge that asks
  for another repository, another action, or several scopes fails closed with `upstream-unavailable`.
- The token goes only to the host of the upstream, and never along a redirect to another host, such as a file host.
- A token is kept in memory per repository until it expires, for at most an hour, and is never written to a log.

Docker Hub limits pulls per address of the client, and every client of mirror pulls from one address: 100 manifest
requests in 6 hours without an account, 200 with a free account. An operator who mirrors Docker Hub for more than a
few machines gives the mirror the credentials of a paid account.

## Client setup

The examples use the mirror `docker-hub` at `mirror.example:4443`. The pull token is the password; the user name
is not checked.

podman, skopeo, buildah, and CRI-O read `containers-registries.conf(5)`:

```toml
[[registry]]
prefix = "docker.io"
location = "registry-1.docker.io"

[[registry.mirror]]
location = "mirror.example:4443/docker-hub"
```

```sh
podman login mirror.example:4443 --username token --password-stdin < token.txt
podman pull docker.io/library/alpine:3
```

The Docker daemon takes a mirror for Docker Hub only, as a host. Set `types.oci.default_mirror = "docker-hub"` and:

```json
{ "registry-mirrors": ["https://mirror.example:4443"] }
```

```sh
docker login mirror.example:4443 --username token --password-stdin < token.txt
```

Any client pulls through a full name, such as `mirror.example:4443/docker-hub/library/alpine:3`.

Docker Hardened Images come from `dhi.io`, which needs a login, so it is a mirror with credentials, such as
`dhi`. Their attestations are served from another registry, `registry.scout.docker.com`
([mirror a repository](https://docs.docker.com/dhi/how-to/mirror/)); a client that verifies them through mirror
needs a second OCI mirror for that registry. This setup is not verified yet.
