# Deploying Authunnel

Use this guide to configure TLS, client discovery, admission and egress. For the exchanges between the client, tunnel server and identity provider, see the [protocol diagrams](PROTOCOL.md).

The **server** runs on Linux and macOS. The examples below use `go run` from a source checkout. When using released binaries, invoke `authunnel-server` with the same flags and environment variables.

## Start server

Choose one TLS mode below. For a server command paired with a working OpenSSH configuration, see the [SSH quickstart](../README.md#start-server).

**Egress posture is required at startup.** Either pass one or more `--allow` rules (recommended) or pass `--allow-open-egress` to explicitly opt into open mode. Running without either is rejected — see the [Security Posture](../README.md#security-posture) section of the README.

**TLS certificate files** (default `:8443`):

```bash
export OIDC_ISSUER='https://<issuer>'
export TOKEN_AUDIENCE='authunnel-server'
export TLS_CERT_FILE='/etc/authunnel/tls/server.crt'
export TLS_KEY_FILE='/etc/authunnel/tls/server.key'

cd server && CGO_ENABLED=0 go run . --allow '*.internal:22'
```

The server validates the TLS key file at startup on POSIX. The resolved
target must:

- be a regular file with no group or world permission bits (`mode &
  0o077 == 0`, e.g. `0600` or `0400`),
- be owned by the current user or by root — any other unprivileged owner
  could read the key, so accepting that ownership would defeat the
  "unreadable by others" contract,
- live under a parent chain that is itself safe against `rename(2)`.

Symlinks are followed so canonical certbot paths such as
`/etc/letsencrypt/live/<domain>/privkey.pem` work out of the box; both
the un-resolved and resolved parent chains are checked for ancestor
safety. As a final step the server opens the key once to confirm it can
actually read it, so an ACL or group-membership mismatch surfaces at
startup rather than mid-handshake. Any failure logs `tls_key_file_unsafe`
and exits. The cert file is public material and is not validated.

**ACME / Let's Encrypt** (default `:443`; server must be reachable on port 443):

```bash
export OIDC_ISSUER='https://<issuer>'
export TOKEN_AUDIENCE='authunnel-server'
export ACME_DOMAINS='authunnel.example.com'
export ACME_CACHE_DIR='/var/cache/authunnel/acme'

cd server && CGO_ENABLED=0 go run . --allow '*.internal:22'
```

Certificates are obtained and renewed automatically using the TLS-ALPN-01 challenge. The cache directory must be writable by the server process and should persist across restarts to avoid hitting Let's Encrypt rate limits. autocert writes Let's Encrypt private keys into this directory, so on POSIX the server applies the same ancestor + leaf checks used for the OIDC cache: the directory is created `0o700` if missing, and an existing one is rejected if it is group/world writable, owned by another unprivileged user, or sits beneath a permissive ancestor.

**Plaintext HTTP** (default `:8080`; for use behind a TLS-terminating reverse proxy):

```bash
export OIDC_ISSUER='https://<issuer>'
export TOKEN_AUDIENCE='authunnel-server'

cd server && CGO_ENABLED=0 go run . --plaintext-behind-reverse-proxy --allow '*.internal:22'
```

In plaintext mode, the server uses `X-Forwarded-Proto` and `X-Forwarded-Host` for WebSocket origin checks and to derive the public resource identifier. Restrict backend access to the trusted proxy and configure it to overwrite both headers. For an HTTPS listener on the standard port, configure nginx as follows.

```nginx
proxy_set_header Host $host;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_set_header X-Forwarded-Host  $host;
```

**`X-Forwarded-For` trust is separate and off by default.** The pre-auth limiter (`--preauth-rate`) keys on the TCP peer address (`RemoteAddr`) unless you explicitly opt in with `--preauth-trust-forwarded-for`. This is deliberately decoupled from `--plaintext-behind-reverse-proxy`: even in plaintext mode, a client-supplied `X-Forwarded-For` cannot mint per-IP buckets by default, so it cannot defeat the limiter. The option is also valid in TLS modes, so a reverse proxy may reach this server over a secured connection and still have its XFF honoured. Modes:

| Mode | Keys on | Use when |
|------|---------|----------|
| `off` (default) | TCP peer (`RemoteAddr`) | The server sees the real client IP directly, or you don't want XFF trusted. |
| `rightmost` | Rightmost XFF entry | **Recommended for a single reverse proxy.** The rightmost entry is the address your immediate proxy appended, so a client-injected leftmost value is ignored. |
| `leftmost` | Leftmost XFF entry | Only on a fully trusted network where the leftmost value is sanitised/overwritten upstream; it is the client's own claim and is otherwise spoofable. |
| `single-hop` | The sole XFF entry | A single trusted proxy that appends exactly one hop; any other count is rejected. |

In any trusting mode, a request whose `X-Forwarded-For` violates the expectation (absent, empty, or the wrong hop count) is rejected with `400`. The trusted client IP is also logged as `forwarded_client_ip`, while `remote_ip` always remains the TCP peer for forensics.

**Why `rightmost` is the easy choice:** every common reverse proxy *appends* the client to `X-Forwarded-For` by default — AWS ALB, HAProxy (`option forwardfor`), Caddy 2's `reverse_proxy`, Traefik, and nginx's `$proxy_add_x_forwarded_for`. With `rightmost`, that append behaviour is exactly what you want: a single trusted proxy appends the real client to the right of any client-supplied prefix, so the value Authunnel reads is spoof-resistant with no special proxy configuration. Use `leftmost` only if your proxy *overwrites* XFF (e.g. nginx `proxy_set_header X-Forwarded-For $remote_addr`, HAProxy `http-request set-header X-Forwarded-For %[src]`, Caddy `header_up X-Forwarded-For {remote_host}`). For multi-proxy chains, neither leftmost nor rightmost reliably identifies the client — terminate at a single proxy you control before forwarding.

## Server flags and environment variables

- `--oidc-issuer` or `OIDC_ISSUER` — required issuer (`iss`) in all modes.
- `--oidc-metadata-url` or `OIDC_METADATA_URL` — trusted metadata URL for server key discovery. Mutually exclusive with `--oidc-jwks-uri`.
- `--oidc-jwks-uri` or `OIDC_JWKS_URI` — trusted signing-key endpoint. Skips startup discovery and requires runtime key access.
- `--token-audience` or `TOKEN_AUDIENCE` — required audience (`aud`) in accepted access tokens.
- `--resource-url` or `RESOURCE_URL` — public base tunnel URL when the server cannot derive it behind a proxy. Exclude the query and fragment.
- `--client-oidc-metadata-url` or `CLIENT_OIDC_METADATA_URL` — metadata URL published to clients. Defaults to `--oidc-metadata-url` and can be used with `--oidc-jwks-uri`.
- `--client-id` or `CLIENT_ID` — registered public client ID to publish.
- `--client-default-scopes` or `CLIENT_DEFAULT_SCOPES` — space-delimited scopes to request. Include `offline_access` if your IdP requires it to issue a refresh token.
- `--client-audience` or `CLIENT_AUDIENCE` — provider-specific `audience` to request during login.
- `--client-resource` or `CLIENT_RESOURCE` — RFC 8707 `resource` to request during login.
- `--client-redirect-port` or `CLIENT_REDIRECT_PORT` — published loopback callback port, 1024–65535. Default `0` leaves the port to the client.
- `--no-resource-metadata` or `NO_RESOURCE_METADATA=true` — disable publication. Incompatible with published client hints.
- `--listen-addr` or `LISTEN_ADDR` (default varies by TLS mode; see above)
- `--log-level` or `LOG_LEVEL` with default `info`
- `--tls-cert` or `TLS_CERT_FILE` — path to TLS certificate PEM
- `--tls-key` or `TLS_KEY_FILE` — path to TLS private key PEM
- `--acme-domain` or `ACME_DOMAINS` (comma-separated) — domain(s) for automatic ACME certificate; repeatable
- `--acme-cache-dir` or `ACME_CACHE_DIR` with default `/var/cache/authunnel/acme`
- `--plaintext-behind-reverse-proxy` or `PLAINTEXT_BEHIND_REVERSE_PROXY=true` — serve plain HTTP, trusting a TLS-terminating reverse proxy for transport security; `X-Forwarded-Proto` and `X-Forwarded-Host` are used for WebSocket origin checks and resource metadata
- `--allow` or `ALLOW_RULES` (comma-separated in env) — restrict outbound connections to matching rules; repeatable. At least one rule is required unless `--allow-open-egress` is set
- `--allow-open-egress` or `ALLOW_OPEN_EGRESS=true` — explicit opt-in for running with no allowlist; mutually exclusive with `--allow`. Use only when arbitrary authenticated egress from the server host is acceptable for the deployment
- `--ip-block` or `IP_BLOCK` (comma-separated in env) — resolved-IP deny-list applied after `--allow`; repeatable. Accepts CIDR (`127.0.0.0/8`), bare IP (`127.0.0.1`), or bracketed IPv6 (`[::1]`, `[fe80::/10]`). When unset and `--no-ip-block` is not set, defaults to the built-in protected set (loopback, IPv4/IPv6 link-local incl. IMDS `169.254.169.254`, unspecified, multicast). Applies in both restrictive and open-egress modes; deny wins over `--allow`
- `--no-ip-block` or `NO_IP_BLOCK=true` — disable the resolved-IP deny-list entirely; mutually exclusive with `--ip-block`. Use only when the deployment legitimately needs to reach default-protected addresses (e.g. tunnelling to a localhost service) and a tighter `--ip-block` list is not sufficient
- `--insecure-oidc-issuer` or `INSECURE_OIDC_ISSUER=true` — allow non-HTTPS OIDC issuer, metadata and JWKS URLs **(development only; do not use in production)**. This relaxes transport security only; it does not widen the set of permitted URL schemes, so `file://` is still refused. Loading a JWKS from disk is not supported — routing `file://` through the shared auth HTTP client would make local files reachable from any redirect that client follows
- `--max-connection-duration` or `MAX_CONNECTION_DURATION` — hard maximum tunnel lifetime (e.g. `4h`, `30m`); default `0` (unlimited)
- `--no-connection-token-expiry` or `NO_CONNECTION_TOKEN_EXPIRY=true` — do not tie tunnel lifetime to access token expiry; by default expiry IS enforced and clients can refresh tokens to extend. Setting this **and** leaving `--max-connection-duration` at `0` removes every enforced lifetime cap; the server logs a `connection_lifetime_unbounded` warning at startup so the posture is visible in logs
- `--expiry-warning` or `EXPIRY_WARNING` — warning period before either longevity limit; default `3m`
- `--expiry-grace` or `EXPIRY_GRACE` — extend the connection deadline beyond the access token's `exp` claim, for the case where a refresh cannot yet return a later `exp`. The tunnel then outlives the token that authorised it, so leave this at `0` unless you have evidence it is needed. That evidence is `token_refresh_accepted_unchanged`, logged at `WARN` when a refresh moved nothing. Note that a grace window at or above `--expiry-warning` suppresses the signal — the warning then fires after `exp`, so every client refreshes normally and none is distinguishable from a broken one; step grace below the warning lead before concluding it can be removed. Default `0` (no grace). [Tunnel lifetime diagram](PROTOCOL.md#tunnel-lifetime)
- `--max-concurrent-tunnels` or `MAX_CONCURRENT_TUNNELS` — server-wide cap on simultaneous tunnels; default `0` (unlimited). Over-cap requests receive `503 Service Unavailable` with `Retry-After`.
- `--max-tunnels-per-user` or `MAX_TUNNELS_PER_USER` — per-subject cap on simultaneous tunnels, keyed on the OIDC `sub` claim; default `0` (unlimited). Over-cap requests receive `429 Too Many Requests` with `Retry-After`.
- `--tunnel-open-rate` or `TUNNEL_OPEN_RATE` — per-user tunnel-open rate (tunnels/sec); default `0` (disabled). Exceeding the rate yields `429` with `Retry-After` derived from the token-bucket delay.
- `--tunnel-open-burst` or `TUNNEL_OPEN_BURST` — burst size for the per-user rate limiter; defaults to `ceil(rate)` when rate is set. Setting burst without rate is a startup error.
- `--dial-timeout` or `DIAL_TIMEOUT` — per-outbound-dial timeout applied to SOCKS CONNECT destinations; default `10s`. Bounds failure time against blackholed targets.
- `--preauth-rate` or `PREAUTH_RATE` — per-source-IP rate limit applied before token parsing on every authenticated route (`/protected`, `/protected/`, any `/protected/*`, and `/protected/tunnel`); requests/sec; default `0` (disabled), max `10000`. Behind a load balancer that already rate-limits anonymous traffic this can stay off; enable it for direct internet exposure so junk JWTs and oversized headers are rejected with `429` before reaching the validator. By default the limiter keys on the TCP peer address; see `--preauth-trust-forwarded-for` to key on `X-Forwarded-For` behind a trusted proxy.
- `--preauth-burst` or `PREAUTH_BURST` — burst size for `--preauth-rate`; defaults to `ceil(rate)` when the rate is set. Setting burst without rate is a startup error.
- `--preauth-trust-forwarded-for` or `PREAUTH_TRUST_FORWARDED_FOR` — how the pre-auth limiter derives the client IP from `X-Forwarded-For`: `off` (default; bucket by the TCP peer), `leftmost`, `rightmost` (recommended for a single reverse proxy), or `single-hop` (require exactly one entry). Decoupled from the listening mode and off by default even under `--plaintext-behind-reverse-proxy`, so a client-supplied header cannot mint new buckets; valid in TLS modes too. In any trusting mode a request whose header violates the expectation is rejected with `400`, and the trusted client IP is logged as `forwarded_client_ip`.

Admission rejections are emitted as structured `warn` log records with `event=tunnel_admission_denied` and a `reason` field (`global`, `per_user`, or `rate`), so operators can distinguish abuse from undersized limits without adding a metrics stack. Pre-auth rejections are logged separately with `event=preauth_rate_limited` so the two layers can be told apart in queries. Per-user policy is keyed on the OIDC `sub` claim; tokens without a stable subject are rejected earlier by the JWT validator before admission runs.

## Issuer metadata and key discovery

Allow outbound access to the JWKS endpoint for the life of the process. First use and unknown key IDs trigger a fetch. Concurrent fetches share one request. Unknown key IDs have no negative cache or retry backoff, so repeated misses can each trigger a new fetch. Use `--preauth-rate` to bound anonymous requests. The startup log `token_validator_ready` reports the active mode. [Tunnel admission diagram](PROTOCOL.md#opening-the-tunnel)

| `discovery_mode` | Startup auth egress | Runtime auth egress | Issuer-to-keys binding |
| --- | --- | --- | --- |
| `derived` (default) | issuer-derived metadata URL | discovered JWKS endpoint | rooted at the issuer's authenticated HTTPS origin |
| `metadata_url` | configured metadata URL | discovered JWKS endpoint | rests on the operator-supplied metadata URL |
| `pinned_jwks` | none | configured JWKS endpoint | asserted by the operator |

The default discovery URL is `<issuer>/.well-known/openid-configuration`. Supply `--oidc-metadata-url` for other locations, including RFC 8414 metadata published before an issuer's path. The document declares its own `issuer`. Comparing it with the configured issuer catches a URL for the wrong tenant. A hostile document can echo the expected issuer and supply its own signing keys, so trust the configured metadata URL as much as the issuer itself.

Pinned JWKS mode logs at warn level because the operator binds the issuer to the key endpoint. Allow any HTTPS redirect targets through the firewall too. Clients still need their own metadata and token endpoints, and the user's browser needs the authorization endpoint. Set `--client-oidc-metadata-url` if clients need a non-default location while the server uses pinned keys.

## Protected-resource metadata and zero-configuration clients

To let users connect with just `--tunnel-url`, publish the registered public client ID and the hints their IdP requires. Check what clients see at `/.well-known/oauth-protected-resource` or at that same prefix followed by the public tunnel path. Both routes serve public metadata. [First-login diagram](PROTOCOL.md#obtaining-the-first-access-token)

```console
$ curl -s https://tunnel.example/.well-known/oauth-protected-resource | jq
{
  "resource": "https://tunnel.example/protected/tunnel",
  "authorization_servers": ["https://idp.example/realms/main"],
  "bearer_methods_supported": ["header"],
  "authunnel_client_id": "authunnel-cli",
  "authunnel_default_scopes": ["openid", "offline_access"]
}
```

The `authunnel_*` fields are client defaults. Explicit client flags take precedence.

| Field | Set by | Fills the client's |
| --- | --- | --- |
| `resource` | `--resource-url` or request-derived public identifier | — (checked by the client against the URL it used) |
| `authorization_servers` | `--oidc-issuer` | `--oidc-issuer` |
| `authunnel_default_scopes` | `--client-default-scopes` | `--oidc-scopes` |
| `authunnel_client_id` | `--client-id` | `--oidc-client-id` |
| `authunnel_authorization_server_metadata_url` | `--client-oidc-metadata-url`, else `--oidc-metadata-url` | `--oidc-metadata-url` |
| `authunnel_audience` | `--client-audience` | `--oidc-audience` |
| `authunnel_resource` | `--client-resource` | `--oidc-resource` |
| `authunnel_redirect_port` | `--client-redirect-port` | `--oidc-redirect-port` |

**Publishing behind a proxy.** Check that `resource` matches the client's tunnel URL after scheme and authority normalization. A mismatched path, escaped path segment or query identifies a different resource. Preserve the query, including a bare `?`, when forwarding both the tunnel and the metadata request.

Set `--resource-url https://tunnel.example/authunnel/protected/tunnel` if the proxy strips a public path prefix. Also set the public URL behind a TLS-terminating layer-4 load balancer that forwards plaintext without `X-Forwarded-Proto`. Use an ASCII hostname (IDNA form for internationalized names) and the exact public path. The server appends the incoming query to this base. Route metadata under `/.well-known/oauth-protected-resource`, outside the authenticated `/protected/` prefix.

**Diagnosing admission responses.** The tunnel server enforces no OAuth scope requirement and never consults the token's `scope` claim for admission. Its `403` at tunnel setup comes from the WebSocket origin check. A failed token produces a `401` Bearer challenge. [Tunnel setup and retry](PROTOCOL.md#opening-the-tunnel)

| Outcome | Status | `WWW-Authenticate` |
|---|---|---|
| No credential, or one this server cannot parse as Bearer | `401` | `Bearer resource_metadata="https://…"` |
| A token that failed validation — signature, issuer, audience, expiry, `nbf` | `401` | `Bearer error="invalid_token", resource_metadata="https://…"` |
| Either of the above, under `--no-resource-metadata` | `401` | as above without `resource_metadata`; where that would leave no parameter at all, `Bearer realm="authunnel"` |
| WebSocket origin check refused | `403` | none |
| Successful tunnel upgrade | `101` | none |

**Client configuration changes.** Supplying a client ID and an issuer or metadata URL skips the lookup, including all optional hints. Such clients must supply any required audience, resource, scopes or fixed callback port themselves. Clients can enforce local configuration with `--no-resource-metadata`. On the server the same flag disables the two metadata routes. Changing a published issuer or client ID requires affected users to authenticate again.

### What `--oidc-issuer` pins, precisely

When a client pins `--oidc-issuer`, a different advertised issuer fails locally. A metadata URL published by the tunnel server must share the pinned issuer's origin, including after redirects. The client logs and ignores a cross-origin hint. To trust another location, supply `--oidc-metadata-url` on the client. A derived or explicitly supplied metadata URL can follow HTTPS redirects.

The issuer pin still permits discovery of client ID, scopes and audience. Set the intended `--oidc-audience` or `--oidc-resource` explicitly when those values must also be pinned. An operator-configured issuer or metadata URL remains trusted when discovery supplies other fields.

### Discovered addresses and the internal-address guard

When the tunnel server chooses the authorization server, the client rejects discovered addresses resolving to loopback, link-local (including cloud IMDS), unspecified or multicast addresses. Private networks such as RFC1918, CGNAT and IPv6 ULA remain reachable.

- **Direct HTTP client connections.** The client checks the advertised address, checks each request and redirect destination, then dials a verified IP. A browser opens the authorization URL using its own network settings, so only the initial address check applies there.
- **Forward proxy.** The initial check still rejects protected addresses visible in local DNS. If local resolution fails, an HTTPS request can proceed through the proxy. The proxy resolves the destination, so the client relies on end-to-end TLS hostname verification. This protection requires HTTPS auth endpoints, a proxy that tunnels TLS without interception, and internal services without client-trusted certificates for hostnames a remote party can choose. A trusted TLS-intercepting proxy can read or modify the exchange even when the client pins `--oidc-issuer`. The client refuses proxied plaintext for remotely chosen endpoints. Use `NO_PROXY` for directly reachable services or supply a trusted issuer or metadata URL.
- **Local development.** A tunnel URL spelled with a loopback literal or a reserved localhost name permits local auth endpoints. A private DNS alias does not enable this exception. Supply `--oidc-issuer` for that case.

## Transport rules on the auth path

Both binaries require advertised endpoints to be HTTP(S) URLs with a host. HTTPS metadata cannot advertise plaintext endpoints, and a metadata, JWKS or token request cannot redirect from HTTPS to plaintext. Even in development, `--insecure-oidc-issuer` permits only HTTP(S). An HTTPS tunnel cannot direct the client to a plaintext issuer.

The client's code exchange and refresh grant must stay on the token endpoint's origin across redirects. A transport refusal stops login. The native app's HTTP loopback callback stays on the user's machine. [Login diagram](PROTOCOL.md#obtaining-the-first-access-token) · [Refresh grant diagram](PROTOCOL.md#renewing-an-open-tunnel-and-rotating-a-refresh-token)

Server discovery errors surface at startup. A JWKS redirect refusal surfaces at first verification or key rotation, when the server fetches keys.

## Egress rules and the resolved-IP deny-list

Rule formats: `host-glob:port`, `host-glob:lo-hi`, `CIDR:port`, `CIDR:lo-hi`, `[IPv6]:port`, `[IPv6]:lo-hi`

IPv6 addresses must use bracketed notation (`[addr]:port`). Unbracketed IPv6 is rejected at startup because the last-colon port split is otherwise ambiguous.

A resolved-IP deny-list runs after the allow check, independently of the egress posture. By default it covers loopback (`127.0.0.0/8`, `::1`), IPv4 link-local (`169.254.0.0/16`, including IMDS `169.254.169.254`), IPv6 link-local (`fe80::/10`), unspecified (`0.0.0.0/8`, `::`), and multicast (`224.0.0.0/4`, `ff00::/8`). A request that the allow-list permits but whose resolved address falls in the deny-list is rejected with `event=socks_connect_denied_ip_blocked` and a `reason` field (`loopback`, `link_local_ipv4`, `link_local_ipv6`, `unspecified`, or `multicast`). RFC1918, CGNAT, and IPv6 ULA ranges are not in the default set.

To replace the default deny-list, pass one or more `--ip-block` rules (or set `IP_BLOCK`):

```bash
# Block only IMDS; loopback becomes reachable subject to --allow
authunnel-server --allow '127.0.0.1:5432' --ip-block '169.254.0.0/16'
```

To disable the guard entirely, pass `--no-ip-block`. This is the only way to reach default-protected addresses when a tighter `--ip-block` list is not sufficient (for example, when running with `--allow-open-egress` and a deliberate need to reach loopback):

```bash
authunnel-server --allow '127.0.0.1:5432' --no-ip-block
authunnel-server --allow-open-egress --no-ip-block   # fully open posture
```

```bash
# Only allow SSH to *.internal and HTTPS to the 10.x network
authunnel-server --allow '*.internal:22' --allow '10.0.0.0/8:443'
# Or via environment variable (comma-separated)
ALLOW_RULES='*.internal:22,10.0.0.0/8:443' authunnel-server
# IPv6 example
authunnel-server --allow '[::1]:22' --allow '[2001:db8::1]:443'
# Explicit open mode (no allowlist) — only if arbitrary egress from the
# server host is genuinely acceptable for the deployment
authunnel-server --allow-open-egress
```

## OIDC Client Registration

For managed client mode, register a **public** OIDC client with:

- standard authorization code flow enabled
- PKCE required with `S256`
- loopback redirect URIs allowed for `http://127.0.0.1/*` or for a specific fixed callback such as `http://127.0.0.1:38081/callback`
- refresh tokens enabled
- scopes that include `openid` and `offline_access`
- an access-token audience that includes the Authunnel resource, for example `authunnel-server`

Once registered, publish the client ID and scopes from the server with `--client-id` and
`--client-default-scopes` so users do not each transcribe them into an `ssh_config` line. See
[Protected-resource metadata and zero-configuration clients](#protected-resource-metadata-and-zero-configuration-clients).

Some providers require an explicit audience/resource parameter on the authorization request before they will populate the access-token `aud` claim. The parameter name differs by provider: Auth0 custom APIs use `audience` (pass `--oidc-audience` on the client, or publish it with `--client-audience` on the server), while providers implementing RFC 8707 resource indicators — notably AWS Cognito — use `resource` (pass `--oidc-resource <url>` or publish `--client-resource <url>`, whose value becomes the `aud`). For Cognito also request the resource server's custom scope, e.g. `--oidc-scopes 'openid https://your-resource/tunnel'`, or publish it with `--client-default-scopes`.

Some providers require an exact loopback callback URL instead of allowing a random local port. Register a fixed callback URL in the IdP, then either publish its port from the server with `--client-redirect-port` or have each client pass `--oidc-redirect-port`.

Some providers require extra configuration before `offline_access` can be requested successfully. When that is not configured, override the client with `--oidc-scopes openid` and rely on cached access tokens only.

## Deployment Hardening Checklist

Before going to production, verify:

- [ ] OIDC issuer is `https://` — `--insecure-oidc-issuer` is **not** set.
- [ ] The startup log line `token_validator_ready` reports the intended `discovery_mode`. `derived` is the default and roots discovery at the issuer's authenticated HTTPS origin. For `metadata_url`, trust the configured metadata URL as much as the issuer. For `pinned_jwks`, confirm the configured issuer/JWKS pairing and its required runtime egress.
- [ ] Tunnel endpoint is `https://` or `wss://` — `--insecure-tunnel-url` is **not** set on the client.
- [ ] The client's `--oidc-issuer` (and `--oidc-metadata-url`, if used) are `https://`, and `--insecure-oidc-issuer` is **not** set on the client either. The server's setting does not cover the client: it is a separate process with its own flags, and it is the side that transmits the refresh token. Discovered issuers are held to the same rule, so this covers clients that configure nothing too.
- [ ] Distribute a trusted HTTPS or WSS tunnel URL. If clients must pin the IdP or requested audience independently, configure those pins locally. [Issuer pinning](#what---oidc-issuer-pins-precisely)
- [ ] If a client is run with `--oidc-metadata-url` and no `--oidc-issuer`, that is a deliberate choice: the document's declared issuer is then adopted rather than checked, so a URL pointing at the wrong tenant is not caught locally.
- [ ] Token-expiry enforcement is active — `--no-connection-token-expiry` is **not** set. By default, tunnels close when the access token expires and clients must refresh. Disabling this removes token expiry as a tunnel lifetime control; tunnels will still close at `--max-connection-duration` if set, but without that limit they persist until the client disconnects.
- [ ] At least one `--allow` rule is configured. `--allow-open-egress` should only appear in deployments where arbitrary authenticated egress from the server host is explicitly acceptable.
- [ ] The default `--ip-block` set is in effect (loopback, link-local incl. IMDS, unspecified, multicast), or any deviation via `--ip-block` / `--no-ip-block` is intentional and documented for the deployment.
- [ ] A hard connection ceiling is set (`--max-connection-duration`) appropriate for your session-length policy.
- [ ] Admission limits are sized for expected load: `--max-concurrent-tunnels`, `--max-tunnels-per-user`, and `--tunnel-open-rate` are set.
- [ ] `--dial-timeout` is set (default `10s`). Setting it to `0` allows authenticated users to hold goroutines open on blackholed destinations indefinitely.
- [ ] The unix-socket path (if used) lives inside a private directory such as `/tmp/authunnel/` (`0700`), not directly under a world-writable parent like `/tmp`.
- [ ] The authunnel server (if using `--plaintext-behind-reverse-proxy`) is not directly reachable over untrusted networks — only the TLS-terminating reverse proxy should be. The proxy must overwrite (not append to) client-supplied `X-Forwarded-Proto` and `X-Forwarded-Host` before forwarding, since these drive WebSocket origin checks and the derived public resource identifier. `X-Forwarded-For` is *not* trusted for per-IP buckets unless you set `--preauth-trust-forwarded-for`; with the recommended `rightmost` mode the proxy's default append behaviour is safe, so no overwrite is needed for bucketing.
