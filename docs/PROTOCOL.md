# Authunnel protocol flows

In managed mode, the Authunnel client is an OAuth public client, the identity provider (IdP) is its authorization server, and the tunnel server is the protected resource. The **access token** authorizes the tunnel. The **refresh token** stays with the client until it is presented to the IdP's token endpoint. SSH authenticates the user to the destination separately.

## Obtaining the first access token

This is the first login with an empty cache. On later connections the client first locks and reads its local cache. A matching access token with more than 60 seconds remaining goes straight to tunnel setup. Otherwise, after resolving the configuration, a matching refresh token takes the refresh-grant path below.

```mermaid
sequenceDiagram
    participant C as Authunnel client
    participant T as Tunnel server
    participant B as User's browser
    participant I as Identity provider
    opt Client ID missing, or both issuer and metadata URL missing
        C->>T: GET protected-resource metadata for the tunnel URL
        T-->>C: Resource identifier, issuer and published client hints
        C->>C: Check exact resource match and apply operator pins
    end
    C->>I: GET authorization server metadata
    I-->>C: Issuer, authorization endpoint and token endpoint
    C->>C: Bind loopback callback, generate state and PKCE verifier
    C->>B: Open authorization URL with state and S256 challenge
    B->>I: User signs in and authorizes the request
    I-->>B: Redirect to loopback callback with code and state
    B->>C: GET callback on 127.0.0.1 with code and state
    C->>C: Verify state
    C->>I: Exchange code and verifier at token endpoint
    I-->>C: Access token and optional refresh token
    C->>C: Save tokens with resolved identity, release cache lock
```

The tunnel URL determines the well-known resource metadata location. The `authunnel_*` client hints are Authunnel extensions. The client derives the IdP metadata URL using OIDC Discovery or reads an explicitly located document, including RFC 8414 metadata. [RFC 9728 §§3–3.3](https://datatracker.ietf.org/doc/html/rfc9728#section-3) · [OpenID Connect Discovery §4](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfig) · [RFC 8414 §3](https://datatracker.ietf.org/doc/html/rfc8414#section-3)

The browser carries the authorization code back to the client. The PKCE verifier travels directly from the client to the token endpoint. The authorization request can include the standard `resource` parameter or a provider-specific `audience` parameter. [OAuth authorization code grant](https://datatracker.ietf.org/doc/html/rfc6749#section-4.1) · [PKCE](https://datatracker.ietf.org/doc/html/rfc7636#section-4) · [Native-app loopback redirect](https://datatracker.ietf.org/doc/html/rfc8252#section-7.3) · [Resource indicators](https://datatracker.ietf.org/doc/html/rfc8707#section-2)

## Opening the tunnel

At startup the tunnel server locates the issuer's signing-key endpoint (`jwks_uri`) using discovery, an explicit metadata URL, or a configured key endpoint. The keys themselves are fetched on demand. With a manually supplied `ACCESS_TOKEN`, the client starts here.

```mermaid
sequenceDiagram
    participant S as SSH client
    participant C as Authunnel client
    participant T as Tunnel server
    participant K as Issuer's key endpoint
    participant D as Destination sshd
    S->>C: Start ProxyCommand for destination host and port
    Note over C: Obtain an access token as above, or use ACCESS_TOKEN
    C->>T: GET /protected/tunnel with WebSocket upgrade and bearer access token
    opt First verification or unknown key ID
        T->>K: GET public signing keys
        K-->>T: JSON Web Key Set
    end
    T->>T: Verify JWT signature, issuer, audience, subject and time claims
    T->>T: Check upgrade, origin and admission limits
    T-->>C: 101 Switching Protocols
    C->>T: SOCKS5 greeting, then CONNECT host and port (binary messages)
    T->>T: Apply destination rules and resolved-IP policy
    T->>D: Open TCP connection
    T-->>C: SOCKS5 success
    S->>D: SSH handshake, host verification and user login via the byte stream
```

The tunnel server uses public keys to verify the bearer token locally. A configured pre-auth limiter runs before verification. A Bearer `invalid_token` challenge during setup triggers managed re-resolution. The client retries the upgrade once if the configuration changed and it obtained a replacement, or another session cached a different usable token. [Bearer challenges](https://datatracker.ietf.org/doc/html/rfc6750#section-3.1) · [JWT claims](https://datatracker.ietf.org/doc/html/rfc7519#section-4.1) · [JWS signatures](https://datatracker.ietf.org/doc/html/rfc7515) · [JWK sets](https://datatracker.ietf.org/doc/html/rfc7517#section-5)

In ProxyCommand mode Authunnel issues the SOCKS5 CONNECT. In Unix-socket mode each local connection gets its own WebSocket and the local application supplies the SOCKS5 exchange. [WebSocket upgrade](https://datatracker.ietf.org/doc/html/rfc6455#section-4) · [SOCKS5 CONNECT](https://datatracker.ietf.org/doc/html/rfc1928#section-4)

## Renewing an open tunnel and rotating a refresh token

Two exchanges run on different connections. The IdP decides which credentials to issue over HTTPS. The tunnel server decides how long the existing stream may stay open. Its `expiry_warning`, `token_refresh`, `token_accepted`, `token_rejected` and `disconnect` messages are **Authunnel JSON in WebSocket text messages**. Binary messages continue to carry the application's traffic. [WebSocket message types](https://datatracker.ietf.org/doc/html/rfc6455#section-5.6)

```mermaid
sequenceDiagram
    participant T as Tunnel server
    participant C as Authunnel client
    participant F as Local token cache
    participant I as IdP token endpoint
    T->>C: expiry_warning (reason = token)
    C->>F: Lock and read latest credentials
    C->>C: Bypass access-token reuse, check resolved cache identity
    C->>I: grant_type=refresh_token with current refresh token R1
    alt IdP rotates the refresh token
        I-->>C: Access token A2 and replacement refresh token R2
        C->>F: Atomically replace entry with A2 and R2
    else IdP omits a replacement
        I-->>C: Access token A2
        C->>F: Atomically replace entry with A2 and retained R1
    end
    C->>F: Release lock
    C->>T: token_refresh carrying only access token A2
    T->>T: Validate A2 and compare it with this tunnel's identity and deadline
    T-->>C: token_accepted or token_rejected
```

The same grant can run before opening a new tunnel. Each process sharing the cache takes the lock before reading it, so the next grant uses the last saved refresh token. Rotation happens in the grant response on the IdP's schedule. If the refresh token is missing, its cache identity has changed, or the IdP rejects the grant, managed mode can run the browser flow again. A transport-policy refusal stops the attempt. Manual mode can only resend its supplied access token. [OAuth refresh grant and replacement semantics](https://datatracker.ietf.org/doc/html/rfc6749#section-6) · [Refresh-token replay protection and rotation](https://datatracker.ietf.org/doc/html/rfc9700#section-4.14.2)

## Tunnel lifetime

With default expiry enforcement the token deadline is `exp` and the warning period is three minutes. A configured grace interval moves the deadline to `exp + grace`. The server checks each replacement's signature and claims, requires the original subject, and permits a future `nbf` only through the current token deadline. Both open states below carry application traffic.

```mermaid
stateDiagram-v2
    [*] --> Open : Upgrade accepted
    Open --> AwaitingRenewal : Token expiry warning
    AwaitingRenewal --> Open : Valid token with later exp / move token deadline
    AwaitingRenewal --> AwaitingRenewal : Same exp / keep deadline and schedule another warning
    AwaitingRenewal --> AwaitingRenewal : Rejected token / keep deadline
    Open --> Closed : Deadline reached or peer closes
    AwaitingRenewal --> Closed : Deadline reached or peer closes
    Closed --> [*]
```

An equal expiry produces `token_accepted` with `not_extended=true`. Inside the warning window the next warning is due halfway through the remaining time. A shorter expiry is rejected. If a configured maximum tunnel duration arrives first, the server closes the tunnel even after a successful renewal. Its advance warning carries `reason=max_duration`, which the client logs. At either deadline the server cancels the tunnel and sends a best-effort `disconnect`.

The grant, handover and deadline checks live in the [client token source](../client/auth.go), [client control-message handler](../client/client.go), [server tunnel handler](../internal/tunnelserver/tunnelserver.go) and [deadline and handover tests](../internal/tunnelserver/longevity_test.go).
