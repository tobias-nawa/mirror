# Client setup

Shows, for one mirror, the address, the config snippet for its package client, the token placeholder, and the CA
certificate the client trusts.

Built so far: both web UIs show the page at `/client-setup`, the mirror chosen with `?mirror=<name>` through a form
without script, and the first mirror when none is chosen. The page reads the mirrors with `listMirrors` and the setup
with `getClientSetup`; `Download ca.crt` sends the certificate of `getCaCertificate` from `/ca.crt` on the same port,
behind the session. Each snippet is the text the core built for the format of its client, shown in a `pre` element
with the HTML escaping of the page. The two error lines follow from the address: `plain HTTP` for an `http` address,
`loopback only` for a host that only this machine reaches. Not built yet: `Copy`, which needs a script file of its
own, and the mirror preset on the token form that `Create pull token` opens.

| Property | Value |
|---|---|
| Web UI | both, the same page: user web UI on the user port 5477, admin web UI on the admin port 4477 ([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)) |
| Roles | reader and higher (scope `packages.read`). `Create pull token` shows for developer and higher |
| Flow | [3. Connect a client](../concepts/02-user-flows.md#3-connect-a-client), steps 1 and 3 |
| Width | 100 columns at most |
| Rules | [certificate verification stays on](../concepts/03-security-defaults.md#defaults), [tokens](../concepts/05-roles-and-auth.md#tokens) |

The frame around the page is the [layout](README.md#layout) of the web UIs.
A `!` marks something that is wrong. Every snippet has the
mirror URL pattern `/<type>/<mirror>/` on the repository port and a placeholder for the token, never a token. No
snippet turns certificate verification off.

## Normal

The developer `carol` chose the mirror `npm-main`. The repository port runs in the mode `mirror-ca`.

```text
mirror                                                                          carol  developer v
Mirrors  Exemptions  Tokens  Client setup
----------------------------------------------------------------------------------------------------

Client setup

Mirror     [npm-main        v]   npm
Address    https://mirror.example.org:6477/npm/npm-main/
Token      pull token                                                       [ Create pull token ]
CA         e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855     [ Download ca.crt ]

~/.npmrc                                                                                 [ Copy ]
  registry=https://mirror.example.org:6477/npm/npm-main/
  //mirror.example.org:6477/npm/npm-main/:_authToken=${MIRROR_TOKEN}
  cafile=<path of ca.crt>

Shell                                                                                    [ Copy ]
  export MIRROR_TOKEN='<token>'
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

~/.npmrc                                                                                 [ Copy ]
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
mirror                                                                          carol  developer v
Mirrors  Exemptions  Tokens  Client setup
----------------------------------------------------------------------------------------------------

Client setup

Mirror     0 mirrors
```

An admin sees `[ Add mirror ]` next to `0 mirrors`, which opens `mirror-add`.

## Errors

```text
! repository port: plain HTTP; go sends no token over HTTP
! address: localhost, loopback only; set repository.public_url or tls.names
```

| Line | When |
|---|---|
| `plain HTTP` | `repository.tls = "off"`. For a Go mirror every request gets 401, because `go` sends credentials over HTTPS only. The other clients send the token in clear text |
| `loopback only` | `repository.public_url` is not set and the first name of `tls.names` is a loopback name, so a client on another machine has no address to use |

## Snippets per package type

The page shows the snippet of the type of the chosen mirror. The examples use the host `mirror.example.org` and the
repository port 6477. `<path of ca.crt>` is where the user saved the file of `Download ca.crt`.

### Go modules

```sh
go env -w 'GOPROXY=https://mirror.example.org:6477/go/go-main'
go env -w 'GONOSUMDB=example.com/corp/*'   # only with a private namespace on this mirror
```

`GONOSUMDB` names the private namespaces of the mirror and nothing else: every other module is checked by `go`
against sum.golang.org, and mirror checks the same records. A module in a private namespace is not in the checksum
database; mirror keeps the hash of its first download and blocks any later change. Without a private namespace the
line is not in the snippet. A namespace with a character outside a module path pattern (letters, digits, and
`. _ ~ / * + -`) is left out. Every value of a shell line is in single quotes, so no character of an address runs
a command. The snippet does not use `GOPRIVATE`: it is also the default of `GONOPROXY`, and `go`
then fetches those modules directly, past mirror ([Go 1.13 release notes](https://go.dev/doc/go1.13#modules)).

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

CA: add `ca.crt` to the certificate store of the system. Do not set `SSL_CERT_FILE`: it replaces that store, and `go`
also reaches sum.golang.org, which a file with the CA of mirror alone does not cover.

### npm

`~/.npmrc`, or `.npmrc` in the project:

```ini
registry=https://mirror.example.org:6477/npm/npm-main/
//mirror.example.org:6477/npm/npm-main/:_authToken=${MIRROR_TOKEN}
cafile=<path of ca.crt>
```

```sh
export MIRROR_TOKEN='<token>'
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
credential-provider = "cargo:token"

[source.crates-io]
replace-with = "mirror"

[http]
cainfo = "<path of ca.crt>"
```

```sh
export CARGO_REGISTRIES_MIRROR_TOKEN='<token>'
```

cargo sends a token to a registry that requires one only through a credential provider configured for it;
`cargo:token` reads the variable. cargo sends the token as the whole value of the `Authorization` header. The
repository port accepts that bare value when it has the mirror token format, as well as `Bearer <token>` and HTTP
Basic ([tokens](../concepts/05-roles-and-auth.md#tokens)).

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
export MIRROR_TOKEN='<token>'
```

CA: add `ca.crt` to the certificate store of the system.

### Maven

`~/.m2/settings.xml`:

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
export MIRROR_TOKEN='<token>'
keytool -importcert -alias mirror-ca -file '<path of ca.crt>' -keystore mirror-trust.jks
export MAVEN_OPTS='-Djavax.net.ssl.trustStore=<path of mirror-trust.jks>'
```

## Sources of the snippets

| Package type | Client reads | Token sent as | CA trusted through | Source |
|---|---|---|---|---|
| Go modules | `GOPROXY`; `GONOSUMDB` for private namespaces; `.netrc`, or `_netrc` on Windows, through `GOAUTH`, whose default is `netrc` | HTTP Basic, over HTTPS only | the certificate store of the system; `SSL_CERT_FILE` replaces it | [Go modules reference: private proxies](https://go.dev/ref/mod#private-module-proxy-auth), [crypto/x509](https://pkg.go.dev/crypto/x509#SystemCertPool) |
| npm | `.npmrc`; `${VAR}` is replaced from the environment; an auth key scoped to the path of the registry | bearer token | `cafile` | [npmrc](https://docs.npmjs.com/cli/v11/configuring-npm/npmrc), [config: cafile](https://docs.npmjs.com/cli/v11/using-npm/config#cafile) |
| PyPI | `pip.conf` or `pip.ini`; `.netrc`, looked up by the host name of the URL | HTTP Basic | `cert` | [pip configuration](https://pip.pypa.io/en/stable/topics/configuration/), [pip authentication](https://pip.pypa.io/en/stable/topics/authentication/#netrc-support), [pip HTTPS certificates](https://pip.pypa.io/en/stable/topics/https-certificates/) |
| Cargo | `[registries.<name>]` with a `sparse+` index; `replace-with` may name a registry of `[registries]`; `CARGO_REGISTRIES_<NAME>_TOKEN` through the provider `cargo:token`, which `credential-provider` must name, because cargo uses no default provider for a registry that requires a token; the token is sent because mirror's `config.json` has `auth-required` | the value of the variable, as the whole `Authorization` header | `http.cainfo` | [source replacement](https://doc.rust-lang.org/cargo/reference/source-replacement.html), [config](https://doc.rust-lang.org/cargo/reference/config.html), [registry authentication](https://doc.rust-lang.org/cargo/reference/registry-authentication.html), [registry index](https://doc.rust-lang.org/cargo/reference/registry-index.html), [web API: authorization](https://doc.rust-lang.org/cargo/reference/registry-web-api.html) |
| NuGet | `nuget.config`; `ClearTextPassword` with `%VAR%` from the environment, also on Linux and macOS; the credential element is named by the key of the source | HTTP Basic, after the `401` with `WWW-Authenticate: Basic` | the certificate store of the system | [nuget.config reference](https://learn.microsoft.com/en-us/nuget/reference/nuget-config-file), [.NET TLS troubleshooting](https://learn.microsoft.com/en-us/dotnet/core/extensions/sslstream-troubleshooting) |
| Maven | `settings.xml`; the `server` whose `id` equals the `mirror` id gives the credentials; `${env.VAR}` from the environment | HTTP Basic | a trust store in `javax.net.ssl.trustStore` | [settings reference](https://maven.apache.org/settings.html), [guide to mirror settings](https://maven.apache.org/guides/mini/guide-mirror-settings.html), [repository over SSL](https://maven.apache.org/guides/mini/guide-repository-ssl.html) |

- NuGet keeps `%MIRROR_TOKEN%` as it is when the variable is unset; the request then gets 401.
- The `cert` of pip, `http.cainfo` of cargo, and `javax.net.ssl.trustStore` of Maven replace the CA list of the
  client. That is enough while the client talks to mirror only.
- The NuGet snippet is tested with the real `dotnet` and a token. A source over plain HTTP also needs
  `allowInsecureConnections="true"` on its `add` element; without it the restore fails with `NU1302`.

## Elements

| Element | Shows | Value from | Action |
|---|---|---|---|
| Mirror | the mirrors the user may see, with their package type | the mirrors | `getClientSetup` for the chosen mirror, scope `packages.read` |
| Address | the address of the repository port with `/<type>/<mirror>/` | `repository.public_url`; without it the first name of `tls.names` with `repository.port` ([config reference](../use/config-reference.md#the-three-servers)) | |
| Token | `pull token`, or `none` for a mirror with `pull_without_token` | the mirror | `Create pull token` opens `tokens` with kind pull and this mirror, developer and higher |
| CA | the SHA-256 fingerprint of the CA certificate, or `certificate of the operator` | `tls.ca_dir`; `repository.tls` | `Download ca.crt`: `getCaCertificate`; the CA key never leaves the host |
| Snippet | the file name and its text for the package client of the type | built from the address and the type; a placeholder for the token | `Copy` copies the text |

- The page changes nothing and writes no audit log entry.
- The same snippets are in [flow 3](../concepts/02-user-flows.md#3-connect-a-client), with the mirror names of
  that flow.

## Text keys

| Key | English |
|---|---|
| `client-setup.title` | Client setup |
| `client-setup.mirror` | Mirror |
| `client-setup.show` | Show |
| `client-setup.no-mirrors` | 0 mirrors |
| `client-setup.address` | Address |
| `client-setup.token` | Token |
| `client-setup.pull-token` | pull token |
| `client-setup.pull-token-role` | pull token, role developer |
| `client-setup.create-token` | Create pull token |
| `client-setup.token-none` | none |
| `client-setup.token-none-audit` | audit log: client address only |
| `client-setup.ca` | CA |
| `client-setup.ca-download` | Download ca.crt |
| `client-setup.ca-operator` | certificate of the operator |
| `client-setup.plain-http` | repository port: plain HTTP; go sends no token over HTTP |
| `client-setup.loopback` | address: <host>, loopback only; set repository.public_url or tls.names |
