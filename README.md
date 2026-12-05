# Authunnel

![Lock](Lock.svg)

Authunnel is an authenticated tunnel for reaching private TCP services, including SSH, through an OAuth2-protected TLS WebSocket conduit.

## Primary use-case: OIDC SSH bastion

OpenSSH launches `authunnel-client` as its `ProxyCommand`. The tunnel server checks the user's access token and its destination policy before connecting to the private SSH host.

### Scope: tunnel authentication, not SSH login

OIDC authorizes the network path. Once the tunnel opens, SSH verifies the destination's host key and authenticates the user with the host's usual keys, certificates, or passwords.

If you want OIDC identity to issue the SSH credential itself, use a purpose-built tool built on open source and open standards, optionally alongside Authunnel:

- **opkssh / OpenPubkey** — embeds an OIDC ID token in the SSH public key so OpenSSH can authenticate the user against their IdP ([github.com/openpubkey/opkssh](https://github.com/openpubkey/opkssh)).
- **Smallstep `step-ca`** with its OIDC provisioner — an open source SSH certificate authority that issues short-lived SSH user certificates after an OIDC browser login ([smallstep.com/docs/step-ca](https://smallstep.com/docs/step-ca/)).

## Documentation

- [Protocol diagrams](docs/PROTOCOL.md) trace login, tunnel setup, access-token renewal and refresh-token rotation, with the standards used at each step.
- [Deployment guide](docs/DEPLOYMENT.md) covers TLS, proxies, identity-provider registration, egress policy and server flags.
- [Development guide](docs/DEVELOPMENT.md) covers the codebase, auth-flow invariants and testing.
- [Example deployments](examples/) provide runnable CloudFormation stacks.

## Security Posture

- **Tunnel admission.** The server verifies the signature, issuer, audience, expiry, subject and time claims before accepting a WebSocket. The bearer token is capped at 8 KiB, the Authorization header at 8 KiB + 64 bytes, and request headers at 16 KiB. Metadata and signing-key fetches have timeouts.
- **Lifetime.** By default, a tunnel closes at access-token expiry. Renewal must preserve the original subject. Revoking a token at the IdP does not immediately close an established tunnel. [Renewal and deadline diagrams](docs/PROTOCOL.md#renewing-an-open-tunnel-and-rotating-a-refresh-token)
- **Transport.** TLS is required by default. Authunnel refuses HTTPS downgrades on metadata and key fetches and pins credential-bearing token requests to their origin. [Transport rules](docs/DEPLOYMENT.md#transport-rules-on-the-auth-path)
- **Egress.** The server requires destination rules or an explicit open-egress opt-in. In both modes the default IP deny-list blocks loopback, link-local addresses (including cloud metadata services), unspecified addresses and multicast. [Egress policy](docs/DEPLOYMENT.md#egress-rules-and-the-resolved-ip-deny-list)

### A trade to understand: where the client's OIDC configuration comes from

With discovery enabled, whoever controls the tunnel URL can choose the IdP login page the user sees. Distribute a trusted tunnel URL. To pin the IdP independently, set `--oidc-issuer`. Pin the requested audience or resource separately if required. To supply the whole configuration locally, set `--no-resource-metadata`. [Issuer pinning](docs/DEPLOYMENT.md#what---oidc-issuer-pins-precisely)

The client checks remotely chosen auth addresses against a protected IP set. For HTTPS through a forward proxy, local DNS checks still run, but the proxy chooses the address and TLS verifies the hostname. [Discovery behind a proxy](docs/DEPLOYMENT.md#discovered-addresses-and-the-internal-address-guard)

### Operator-controlled

Set per-user and global admission limits, pre-auth rate limits, and any hard session deadline to suit the deployment. Structured logs correlate the HTTP request (`request_id`), upstream trace (`trace_id`) and tunnel (`tunnel_id`). Destination logging covers the connections this server opens. Onward connections through a second proxy are outside its view. [Deployment hardening checklist](docs/DEPLOYMENT.md#deployment-hardening-checklist)

## Usage

### Prerequisites

- Released `authunnel-server` and `authunnel-client` binaries for your
  platform. Go is only needed if you build from source or run the `go run`
  examples below.
- An OIDC provider that issues JWT access tokens carrying both a server audience (emitted as `aud`) and a non-empty `sub` — Authunnel pins each tunnel's refresh identity to `sub`, so tokens without one are rejected at admission. Most IdPs emit `sub` by default; on Keycloak 26+ the client's default scopes must cover it (the built-in `basic` scope, or an equivalent custom scope with an `oidc-sub-mapper` — see [`testenv/keycloak/authunnel-realm.json`](testenv/keycloak/authunnel-realm.json) for a working example)
- A TLS certificate trusted by the client runtime (for TLS-files mode; not required for ACME or plaintext-behind-reverse-proxy modes)

The **server** runs on Linux and macOS. The **client** runs on Linux, macOS, and Windows (10 1803 or later).

For local testing from source, see the [Keycloak development environment](docs/DEVELOPMENT.md#local-keycloak-test-environment).

### Start server

This example uses `bastion.example.com:8443` as the public tunnel endpoint and permits SSH to `build.internal:22`. Substitute your own names in both examples. The client must trust the TLS certificate for the bastion, and the bastion must be able to resolve and reach the SSH host.

Register a public client named `authunnel-cli` with an S256 PKCE callback of `http://127.0.0.1:38081/callback`. Configure the IdP to issue access tokens for `authunnel-server` with a non-empty `sub` and to allow the scopes `openid offline_access`. For providers requiring an explicit audience or resource parameter, publish it with `--client-audience` or `--client-resource`. [Provider-specific registration](docs/DEPLOYMENT.md#oidc-client-registration)

Run on the bastion with the released server binary on your path. Replace the issuer and certificate paths with your own.

```sh
export OIDC_ISSUER='https://idp.example.com/realms/authunnel'
export TOKEN_AUDIENCE='authunnel-server'
export TLS_CERT_FILE='/etc/authunnel/tls/server.crt'
export TLS_KEY_FILE='/etc/authunnel/tls/server.key'

authunnel-server --client-id authunnel-cli --client-redirect-port 38081 \
  --client-default-scopes 'openid offline_access' --allow 'build.internal:22'
```

### Managed OIDC client mode

Install `authunnel-client` on your path. Add this entry to `~/.ssh/config`, using your SSH account on the destination host. Keep `ProxyCommand` on one line.

```sshconfig
Host internal-host
  HostName build.internal
  Port 22
  User myuser
  ProxyCommand authunnel-client --tunnel-url https://bastion.example.com:8443/protected/tunnel --proxycommand %h %p
```

Run `ssh internal-host`. OpenSSH passes `build.internal 22` to Authunnel. On first use the client discovers the login settings from the bastion and opens the browser. After login, SSH verifies the destination's host key and requests the usual SSH credentials.

On Windows, the same entry works with `authunnel-client.exe` on your path. For an installation under `Program Files`, use this `ProxyCommand` line.

```sshconfig
  ProxyCommand "C:\Program Files\Authunnel\authunnel-client.exe" --tunnel-url https://bastion.example.com:8443/protected/tunnel --proxycommand %h %p
```

Client flags override published values. Supplying the client ID and either an issuer or a metadata URL skips the tunnel-server lookup entirely, including its optional hints.

| Client option | Use |
| --- | --- |
| `--tunnel-url` | Required HTTPS or WSS endpoint. Overrides `AUTHUNNEL_TUNNEL_URL`. |
| `--proxycommand`, `--unix-socket` | Bridge SSH stdio or expose a local SOCKS5 socket. |
| `--oidc-issuer`, `--oidc-client-id` | Set the expected issuer and registered public client ID. |
| `--oidc-metadata-url` | Set a trusted metadata URL. Without an issuer pin, the client adopts the issuer the document declares. |
| `--oidc-audience`, `--oidc-resource` | Request the audience or resource required by your IdP. |
| `--oidc-scopes` | Override the published scopes. The fallback is `openid offline_access`. |
| `--oidc-redirect-port` | Override the published callback port for a registration requiring an exact redirect URL. |
| `--oidc-no-browser` | Print the login URL on stderr for the user to open. |
| `--oidc-cache` | Defaults to `authunnel/tokens.json` under the OS user configuration directory. See [Token cache at rest](#token-cache-at-rest). |
| `--no-resource-metadata` | Disable the lookup. Supply a client ID and either an issuer or a metadata URL. |
| `--insecure-oidc-issuer`, `--insecure-tunnel-url` | Permit plaintext auth or tunnel endpoints for local development only. |

For the provider settings that go with these options, see [OIDC client registration](docs/DEPLOYMENT.md#oidc-client-registration).

### Manual token (not recommended; for testing only)

A pre-obtained bearer token can be supplied via the `ACCESS_TOKEN`
environment variable. This is mutually exclusive with all managed OIDC
flags. There is no command-line equivalent: bearer tokens passed as
arguments would be visible via process listings and shell history.

The examples below source the token from a secrets manager so the literal
value never appears in shell history or argv. Substitute whichever helper
you use (`pass`, `vault kv get`, `op read`, `security find-generic-password
-w`, `gpg --decrypt`, etc.); the goal is that the token comes from outside
the typed command line.

```bash
# The ACCESS_TOKEN= prefix scopes the value to this single client
# invocation; it is not exported to the shell. Avoid
# `export ACCESS_TOKEN=<literal>`, which writes the token to shell history.
cd client
ACCESS_TOKEN="$(pass show authunnel/access-token)" \
  CGO_ENABLED=0 SSL_CERT_FILE=../cert.pem go run . \
    --tunnel-url https://localhost:8443/protected/tunnel \
    --unix-socket /tmp/authunnel/proxy.sock
```

ProxyCommand example, same pattern:

```bash
ACCESS_TOKEN="$(pass show authunnel/access-token)" /path/to/authunnel-client \
  --tunnel-url https://localhost:8443/protected/tunnel \
  --proxycommand internal-host 22
```

If you already export `ACCESS_TOKEN` from a wrapper script or a
shell-startup integration with your secrets manager, you can omit the
inline substitution and just invoke the client directly.

### Unix socket SOCKS5 endpoint

```bash
cd client
CGO_ENABLED=0 SSL_CERT_FILE=../cert.pem go run . \
  --tunnel-url https://<host>:8443/protected/tunnel \
  --unix-socket /tmp/authunnel/proxy.sock
```

Use with `socat` in an SSH `ProxyCommand`:

```sshconfig
Host internal-host-via-socat
  HostName internal-host
  User myuser
  ProxyCommand socat - SOCKS5:/tmp/authunnel/proxy.sock:%h:%p
```

If the unix-socket parent directory does not already exist, the client creates
it with `0700` permissions. It also tightens the socket itself to `0600` so
other local users cannot connect by default on shared hosts.

On shared POSIX hosts the client fails closed if the socket's parent directory
is group- or world-writable, or if it is owned by another local user. It also
walks every ancestor up to the filesystem root: any ancestor directory a peer
can `rename(2)` past would let them swap the private subtree between
validation and bind, so ancestors that are writable by others without the
sticky bit, or owned by an unprivileged user other than the operator, are
rejected too. Sticky directories (the classic case is `/tmp`, mode `1777`)
are accepted as ancestors because sticky-bit semantics restrict renames to
the entry's owner — but the leaf must still be a private subdirectory (for
example `/tmp/authunnel/`, mode `0700`), so point `--unix-socket` at a file
inside it rather than directly at `/tmp/proxy.sock`. A bare filename like
`--unix-socket proxy.sock` is validated against the current working
directory under the same rules, so starting the client from a shared cwd
(such as `/tmp` itself) is refused. The same checks apply to the OIDC token
cache directory (`--oidc-cache`) and its advisory-lock companion file, so a
directory that is safe for the socket is also safe for cached tokens.

#### Token cache at rest

Managed OIDC mode writes the cached access token and refresh token to
`--oidc-cache` as plaintext JSON. Confidentiality on disk is enforced by
POSIX filesystem permissions alone: the cache file is created `0600` via
atomic rename, inside a `0700` directory whose ancestors have been
validated against peer `rename(2)` as described above.

The client also re-validates an existing cache file before reading it, so
a `tokens.json` left over from another tool with `0o644` (or any
group/world bit), with a foreign owner, or replaced by a symlink is
rejected with a `validate OIDC token cache:` startup error rather than
silently honoured. The fix is one of `chmod 600
~/.config/authunnel/tokens.json` (POSIX) or deleting the file and
re-authenticating; the validator deliberately does not auto-chmod, so
the audit signal is preserved.

This design matches the pattern used by most OIDC CLIs, but operators
should be explicit about what it does and does not defend against:

- **Defended:** read access by other unprivileged users on the same host,
  including concurrent attackers who can observe the config directory but
  not write into it.
- **Not defended:** the machine's root user, offline forensic access to an
  unencrypted disk or disk image, backups of the user's config directory,
  or any process running as the same uid (which by construction already
  has the same tokens available through the authunnel client itself).

If your threat model requires stronger at-rest protection, either run
authunnel on a system with full-disk encryption (so offline disk access is
excluded), or supply the access token directly via `ACCESS_TOKEN` from a
secrets manager so no refresh token is ever persisted by authunnel.

During listener creation the client restricts its process umask to `0o077`,
so the socket inode is created owner-only in the first place; the follow-up
`chmod` to `0600` is kept as a safety net for filesystems that ignore umask
on AF_UNIX bind. Stale-socket cleanup after a previous crash refuses to
remove anything other than a unix-domain socket owned by the current user,
so a regular file accidentally placed at the socket path will surface as an
error rather than being silently unlinked.

Unix socket mode works on Windows 10 1803 and later. Windows uses NTFS ACLs
rather than POSIX mode bits, so the parent-directory safety check there only
verifies that the target path exists as a directory; detailed ACL inspection
is out of scope and operators should rely on the default `%AppData%`
location, which is already user-scoped.

## Versioning

Authunnel follows [Semantic Versioning](https://semver.org/). A new major version may introduce breaking changes to configuration flags, environment variables, or the wire protocol. Check the release notes before upgrading across a major version boundary.

## Release artifact verification

Release assets are accompanied by SHA-256 checksums and GitHub artifact
attestations. After downloading an asset, verify its provenance with:

```sh
gh attestation verify authunnel-client-linux-amd64 -R dkj/authunnel
```

## License

See [`LICENSE`](./LICENSE).
