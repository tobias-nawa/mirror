# 0079: An OCI mirror is the first path segment after /v2/ on the repository port

## Context

Every other package type reaches a mirror at `/<type>/<name>/` on the repository port. An OCI client cannot: it
always starts at `/v2/` of a host ([OCI distribution specification](https://github.com/opencontainers/distribution-spec/blob/main/spec.md),
endpoints end-1 to end-3), and the repository name follows `/v2/`.

The clients reach a mirror in three ways:

- A name with a path. `podman`, `skopeo`, and every client of `containers-registries.conf(5)` accept a mirror
  `location` of the form `host[:port]/path`; the path becomes the first part of the repository name, so the
  requests go to `/v2/<path>/<repository>/...`. A full image name such as `mirror.example:4443/docker-hub/library/alpine:3`
  works the same way with any client.
- A host only. The Docker daemon setting `registry-mirrors` applies to Docker Hub only, and its documentation
  shows a host without a path ([Mirror the Docker Hub library](https://docs.docker.com/docker-hub/image-library/mirror/)).
  The requests go to `/v2/<repository>/...`, such as `/v2/library/alpine/manifests/3`.
- A token server. A registry that asks for a Bearer token names the token server in its challenge. A client then
  asks that server, not the registry, for a token.

Alternatives considered:

| Option | Effect |
|---|---|
| A host name per OCI mirror, chosen by the Host header | No ambiguity, and the Docker daemon works. Each mirror needs a DNS name and a name in the certificate. |
| The mirror name as the first segment after `/v2/` | One port, one certificate, and every client that takes a path works. The Docker daemon needs a default mirror for paths without a mirror name. |
| A port per OCI mirror | Every client works with a host only, at the cost of a listener, a firewall rule, and a certificate per mirror. |

## Decision

Decision: an OCI mirror is reached at `/v2/<mirror-name>/<repository>/...` on the repository port, because one port
and one certificate then serve every OCI mirror and every client that takes a path.

- `GET /v2/` answers `200` to a request with a valid token and `401` with only the challenge
  `WWW-Authenticate: Basic realm="mirror"` otherwise. The token is the password of Basic authentication, as for the
  other package types; a Bearer challenge would send the client to a token server that does not exist.
- For a client that knows only a host, the setting `types.oci.default_mirror` names one OCI mirror. It is empty
  by default, so `/v2/<repository>/...` without a mirror name is refused until the operator names one. When it is
  set, a path whose first segment is no OCI mirror goes to the default mirror with the whole path as the
  repository.
- A mirror name wins over a repository of the upstream with the same first segment: with a mirror `docker-hub`,
  `/v2/docker-hub/x/manifests/1` is the repository `x` of that mirror, never the repository `docker-hub/x` of the
  default mirror.
- A mirror name that is a word of the OCI paths (`v2`, `_catalog`) is refused when the mirror is created.
- mirror reaches an upstream that asks for a Bearer token itself. It sends the credentials of the upstream only to
  a token server that the adapter names for a known upstream or that the operator names in the config. A token
  server that the upstream names and nobody allowed fails closed with a reason code.

## Consequences

- The client setup for podman and skopeo is one `[[registry.mirror]]` entry with a path; for Docker it is
  `registry-mirrors` and the default mirror.
- A Docker Hub organization with the same name as an OCI mirror cannot be pulled through the default mirror. The
  operator names the mirror so it does not collide, or pulls through a name with a path.
- Whether the Docker daemon sends the path of a `registry-mirrors` entry is not verified; the client setup gives it
  a host only.
- The routes of the repository port gain `/v2/` next to `/<type>/<name>/`.

## Status

Accepted.
