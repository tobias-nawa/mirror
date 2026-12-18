# Client setup

Shows, for one mirror, the address, the config snippet for its package client, the token placeholder, and the CA
certificate the client trusts.

| Property | Value |
|---|---|
| Web UI | both, the same page: user web UI on the user port 5477, admin web UI on the admin port 4477 ([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)) |
| Roles | reader and higher (scope `packages.read`). `Create pull token` shows for developer and higher |
| Flow | [3. Connect a client](../concepts/02-user-flows.md#3-connect-a-client), steps 1 and 3 |
| Width | 100 columns at most |
| Rules | [certificate verification stays on](../concepts/03-security-defaults.md#defaults), [tokens](../concepts/05-roles-and-auth.md#tokens) |

The frame around the page is the shared layout of the web UIs, issue
[#19](https://github.com/tobias-nawa/mirror/issues/19). A `!` marks something that is wrong. Every snippet has the
mirror URL pattern `/<type>/<mirror>/` on the repository port and a placeholder for the token, never a token. No
snippet turns certificate verification off.

## Normal

The developer `carol` chose the mirror `npm-main`. The repository port runs in the mode `mirror-ca`.

```text
mirror   Client setup                                                               carol  developer
----------------------------------------------------------------------------------------------------
Mirror     [npm-main        v]   npm
Address    https://mirror.example.org:6477/npm/npm-main/
Token      pull token                                                         [Create pull token]
CA         e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855       [Download ca.crt]

~/.npmrc                                                                                   [Copy]
  registry=https://mirror.example.org:6477/npm/npm-main/
  //mirror.example.org:6477/npm/npm-main/:_authToken=${MIRROR_TOKEN}
  cafile=<path of ca.crt>

Shell                                                                                      [Copy]
  export MIRROR_TOKEN=<token>
----------------------------------------------------------------------------------------------------
```

## Reader

A reader has no pull token, so the page shows the snippet and no token action.

```text
Token      pull token, role developer
```

## Mirror without a token

With `mirrors.<name>.pull_without_token` on, the snippet has no token line.

```text
Mirror     [npm-docs        v]   npm
Address    https://mirror.example.org:6477/npm/npm-docs/
Token      none   audit log: client address only

~/.npmrc                                                                                   [Copy]
  registry=https://mirror.example.org:6477/npm/npm-docs/
  cafile=<path of ca.crt>
```

## Certificate of the operator

With `repository.tls = "certificate"` or `"proxy"`, the client trusts the certificate through the certificate
store of its system, and the page has no CA line and no `cafile`.

```text
CA         certificate of the operator
```

## Empty

```text
mirror   Client setup                                                               carol  developer
----------------------------------------------------------------------------------------------------
Mirror     0 mirrors
----------------------------------------------------------------------------------------------------
```

An admin sees `[Add mirror]` next to `0 mirrors`, which opens `mirror-add`.

## Errors

```text
! repository port: plain HTTP; go sends no token over HTTP
! address unknown: no name in tls.names for other machines
```

| Line | When |
|---|---|
| `plain HTTP` | `repository.tls = "off"`. For a Go mirror every request gets 401, because `go` sends credentials over HTTPS only. The other clients send the token in clear text |
| `address unknown` | `tls.names` holds loopback names only, so a client on another machine has no name to use ([open decisions](#open-decisions)) |

## Snippets per package type

The page shows the snippet of the type of the chosen mirror. The examples use the host `mirror.example.org` and the
repository port 6477. `<path of ca.crt>` is where the user saved the file of `Download ca.crt`.

### Go modules

```sh
go env -w GOPROXY=https://mirror.example.org:6477/go/go-main
```

`~/.netrc`, on Windows `%USERPROFILE%\_netrc`. The `go` command looks the entry up by host and port when the URL has
a port, so the file has both entries ([flow 3](../concepts/02-user-flows.md#3-connect-a-client)):

```text
machine mirror.example.org
login token
password <token>

machine mirror.example.org:6477
login token
password <token>
```

CA: add `ca.crt` to the certificate store of the system. `SSL_CERT_FILE=<file>` replaces that store for `go`, so the
file then needs every other CA the `go` command uses too.

### npm

`~/.npmrc`, or `.npmrc` in the project:

```ini
registry=https://mirror.example.org:6477/npm/npm-main/
//mirror.example.org:6477/npm/npm-main/:_authToken=${MIRROR_TOKEN}
cafile=<path of ca.crt>
```

```sh
export MIRROR_TOKEN=<token>
```

### PyPI

`pip.conf`, on Windows `pip.ini`:

```ini
[global]
index-url = https://mirror.example.org:6477/pypi/pypi-main/simple/
cert = <path of ca.crt>
```

The token goes into `~/.netrc` as for Go, with the same two entries.

### Cargo

`~/.cargo/config.toml`:

```toml
[registries.mirror]
index = "sparse+https://mirror.example.org:6477/cargo/cargo-main/"

[source.crates-io]
replace-with = "mirror"

[http]
cainfo = "<path of ca.crt>"
```

```sh
export CARGO_REGISTRIES_MIRROR_TOKEN="Bearer <token>"
```

cargo puts the token into the `Authorization` header as it is, and mirror reads a bearer token or HTTP Basic
([tokens](../concepts/05-roles-and-auth.md#tokens)), so the value starts with `Bearer `.

### NuGet

`nuget.config` in the solution folder:

```xml
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="mirror" value="https://mirror.example.org:6477/nuget/nuget-main/index.json" />
  </packageSources>
  <packageSourceCredentials>
    <mirror>
      <add key="Username" value="token" />
      <add key="ClearTextPassword" value="%MIRROR_TOKEN%" />
    </mirror>
  </packageSourceCredentials>
</configuration>
```

```sh
export MIRROR_TOKEN=<token>
```

CA: add `ca.crt` to the certificate store of the system.

### Maven (planned)

The Maven adapter is planned. `~/.m2/settings.xml`:

```xml
<settings>
  <mirrors>
    <mirror>
      <id>mirror</id>
      <mirrorOf>*</mirrorOf>
      <url>https://mirror.example.org:6477/maven/maven-main/</url>
    </mirror>
  </mirrors>
  <servers>
    <server>
      <id>mirror</id>
      <username>token</username>
      <password>${env.MIRROR_TOKEN}</password>
    </server>
  </servers>
</settings>
```

```sh
export MIRROR_TOKEN=<token>
keytool -importcert -alias mirror-ca -file <path of ca.crt> -keystore mirror-trust.jks
export MAVEN_OPTS="-Djavax.net.ssl.trustStore=<path of mirror-trust.jks>"
```

## Sources of the snippets

| Package type | Client reads | Token sent as | CA trusted through | Source |
|---|---|---|---|---|
| Go modules | `GOPROXY`; `.netrc`, or `_netrc` on Windows, through `GOAUTH`, whose default is `netrc` | HTTP Basic, over HTTPS only | the certificate store of the system; `SSL_CERT_FILE` replaces it | [Go modules reference: private proxies](https://go.dev/ref/mod#private-module-proxy-auth), [crypto/x509](https://pkg.go.dev/crypto/x509#SystemCertPool) |
| npm | `.npmrc`; `${VAR}` is replaced from the environment; an auth key scoped to the path of the registry | bearer token | `cafile` | [npmrc](https://docs.npmjs.com/cli/v11/configuring-npm/npmrc), [config: cafile](https://docs.npmjs.com/cli/v11/using-npm/config#cafile) |
| PyPI | `pip.conf` or `pip.ini`; `.netrc`, looked up by the host name of the URL | HTTP Basic | `cert` | [pip configuration](https://pip.pypa.io/en/stable/topics/configuration/), [pip authentication](https://pip.pypa.io/en/stable/topics/authentication/#netrc-support), [pip HTTPS certificates](https://pip.pypa.io/en/stable/topics/https-certificates/) |
| Cargo | `[registries.<name>]` with a `sparse+` index; `replace-with` may name a registry of `[registries]`; `CARGO_REGISTRIES_<NAME>_TOKEN` through the default provider `cargo:token`; the token is sent because mirror's `config.json` has `auth-required` | the value of the variable, as the `Authorization` header | `http.cainfo` | [source replacement](https://doc.rust-lang.org/cargo/reference/source-replacement.html), [config](https://doc.rust-lang.org/cargo/reference/config.html), [registry authentication](https://doc.rust-lang.org/cargo/reference/registry-authentication.html), [registry index](https://doc.rust-lang.org/cargo/reference/registry-index.html), [web API: authorization](https://doc.rust-lang.org/cargo/reference/registry-web-api.html) |
| NuGet | `nuget.config`; `ClearTextPassword` with `%VAR%` from the environment, also on Linux and macOS; the credential element is named by the key of the source | HTTP Basic, after the `401` with `WWW-Authenticate: Basic` | the certificate store of the system | [nuget.config reference](https://learn.microsoft.com/en-us/nuget/reference/nuget-config-file), [.NET TLS troubleshooting](https://learn.microsoft.com/en-us/dotnet/core/extensions/sslstream-troubleshooting) |
| Maven, planned | `settings.xml`; the `server` whose `id` equals the `mirror` id gives the credentials; `${env.VAR}` from the environment | HTTP Basic | a trust store in `javax.net.ssl.trustStore` | [settings reference](https://maven.apache.org/settings.html), [guide to mirror settings](https://maven.apache.org/guides/mini/guide-mirror-settings.html), [repository over SSL](https://maven.apache.org/guides/mini/guide-repository-ssl.html) |

- NuGet keeps `%MIRROR_TOKEN%` as it is when the variable is unset; the request then gets 401.
- The `cert` of pip, `http.cainfo` of cargo, and `javax.net.ssl.trustStore` of Maven replace the CA list of the
  client. That is enough while the client talks to mirror only.
- The Cargo and NuGet snippets were checked against the documentation and not yet against the real clients with a
  token.

## Elements

| Element | Shows | Value from | Action |
|---|---|---|---|
| Mirror | the mirrors the user may see, with their package type | the mirrors | `getClientSetup` for the chosen mirror, scope `packages.read` |
| Address | `https://<name>:<port>/<type>/<mirror>/` on the repository port | `tls.names` and `repository.port` ([open decisions](#open-decisions)) | |
| Token | `pull token`, or `none` for a mirror with `pull_without_token` | the mirror | `Create pull token` opens `tokens` with kind pull and this mirror, developer and higher |
| CA | the SHA-256 fingerprint of the CA certificate, or `certificate of the operator` | `tls.ca_dir`; `repository.tls` | `Download ca.crt`: `getCaCertificate`; the CA key never leaves the host |
| Snippet | the file name and its text for the package client of the type | built from the address and the type; a placeholder for the token | `Copy` copies the text |

- The page changes nothing and writes no audit log entry.
- The same snippets are in [flow 3](../concepts/02-user-flows.md#3-connect-a-client), with the mirror names of
  that flow.

## Open decisions

| Decision | Options | Recommendation |
|---|---|---|
| The address that clients use for the repository port | a. the first entry of `tls.names` that is not loopback, with `repository.port`; b. a new key `repository.public_url`, as the user port and the admin port have | b: behind a reverse proxy (`tls = "proxy"`) or a load balancer the name and port of the client differ from the listener, and no rule can guess them |
| Token for Cargo | a. the snippet writes `Bearer <token>`; b. mirror also reads an `Authorization` header that holds the token alone | a, after a test with cargo: it keeps one rule for the header on every port |
