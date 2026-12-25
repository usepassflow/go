# passflow-go

Go libraries for services that accept [Passflow](https://github.com/usepassflow/passflow) tokens. `auth` protects an HTTP endpoint with a verified access token. When the token's authentication is too weak or too old, it answers with the RFC 9470 step-up challenge that the Passflow browser SDK understands.

```bash
go get github.com/usepassflow/go/auth
```

Requires Go 1.27 or newer, and its only dependency is `github.com/golang-jwt/jwt/v5` v5.3.1.

## Use it

```go
verifier, err := auth.NewVerifier(auth.Config{
	Issuer:    "https://auth.example.com",
	Audiences: []string{"7f3a9c21d4b8e6"}, // Passflow application IDs that may call this API
})
if err != nil {
	log.Fatal(err)
}

mux := http.NewServeMux()
mux.Handle("GET /invoices", verifier.Require(auth.AAL2)(http.HandlerFunc(invoices)))
mux.Handle("POST /transfers", verifier.RequireFresh(5*time.Minute)(http.HandlerFunc(transfers)))
```

`Require` demands an assurance level (`acr`) and `RequireFresh` demands a recent authentication (`auth_time`, compared in whole seconds), and both verify the token on demand. On Chi or any router built on `net/http`, put `verifier.Authenticate` upstream and use the package-level `auth.Require` and `auth.RequireFresh` behind it, which act on the claims it produced. Read the claims in a handler with `auth.ClaimsFromContext(r.Context())`.

`Claims.Scopes` is the token's `scope` claim split on spaces. `Claims.Tenants` holds the `tenants` claim by tenant ID: each entry's `Name`, its `Roles` in the tenant's root group and its other `Groups`. `Claims.Roles(tenantID)` returns a copy of a tenant's roles and `Claims.HasRole` checks one. Passflow writes `tenants` into an access token only when the app's or resource's access-token claim list names `tenants`, so by default `Tenants` is empty. An entry that does not decode is left out and the token stays valid. This version needs a Passflow server that writes the `tenants` claim and the `scope` string. Against an older server, which writes `passflow_tm`, every role check denies. A server before v0.63.0 does not write the `scope` string either, so there every scope check denies too.

The Passflow documentation has a step-by-step Go tutorial ([Protect a Go API](https://docs.usepassflow.com/get-started/go-api)) and a runnable API in `examples/resource-server`.

### Gin

The Gin adapter is a separate module, so the core module's dependencies stay at one:

```bash
go get github.com/usepassflow/go/auth/authgin
```

```go
protected := router.Group("/", authgin.Authenticate(verifier))
protected.GET("/invoices", authgin.Require(auth.AAL2), invoices)
```

### Protect an MCP server

`NewProtectedResource` makes the API an OAuth protected resource (RFC 9728). The resource URL is the only audience, so leave `Config.Audiences` empty. Register the same URL, with its scopes, under `oidc.resources` in Passflow. The token's `aud` carries the URL exactly as it is registered and the SDK compares it byte for byte, so `Resource` must match the registered URI to the byte: `https://mcp.example.com/mcp/` with a trailing `/` is another resource, and its tokens get 401.

```go
resource, err := auth.NewProtectedResource(
	auth.Config{Issuer: "https://auth.example.com"},
	auth.ProtectedResourceConfig{
		Resource: "https://mcp.example.com/mcp",
		Scopes:   []string{"mcp"}, // what a client needs to start
		Name:     "Notes",
	},
)
if err != nil {
	log.Fatal(err)
}

mux.Handle(resource.MetadataPath(), resource.MetadataHandler())
mux.Handle("/mcp", resource.RequireScopes("mcp")(mcpHandler))
```

`RequireScopes` authenticates on demand. A scope is what the user delegated to the client, not what the user may do, so check the user's own permissions in the handler. `Claims.HasScopes` checks a scope there, and `Claims.ClientID` is the client the token was issued to. `auth.Require` and `auth.RequireFresh` work behind `resource.Authenticate`.

| Situation | Status | `WWW-Authenticate` |
|---|---|---|
| No token | 401 | `Bearer scope="mcp", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"` |
| Invalid token | 401 | `Bearer error="invalid_token", scope="mcp", resource_metadata="…"` |
| Missing scope | 403 | `Bearer error="insufficient_scope", scope="mcp notes:write", resource_metadata="…"` |
| Step-up | 401 | the step-up challenge below, then `, resource_metadata="…"` |

The 403 lists every scope the route requires.

## Accept the token from a cookie

Turn this on for an app whose `token_delivery_method` is `cookie`. Its pages hold no token, so the browser sends the access token to your API in a cookie:

```go
verifier, err := auth.NewVerifier(auth.Config{
	Issuer:    "https://auth.example.com",
	Audiences: []string{"7f3a9c21d4b8e6"},
	Cookie: &auth.CookieConfig{
		AppID:   "7f3a9c21d4b8e6",
		Origins: []string{"https://app.example.com"},
		Layout:  "sub_zone", // the app's cookie layout in Passflow; default "single_host"
	},
})
```

A Bearer token still works and wins over the cookie. The cookie's token must be issued to `AppID`.

`Layout` decides which cookie name is read. With `single_host` in place of a shared layout, or the reverse, every cookie request gets 401, and the server's log has one line that names `CookieConfig.Layout`. `sub_zone` and `parent_domain` use the same cookie name, so a mix-up of those two is not noticed. The layout also decides which API gets the cookie:

| Cookie layout | The API gets the cookie when |
|---|---|
| `single_host` (the default, and the only one for a BFF app) | it is on the same host as the app's `/auth` |
| `sub_zone` | its host is the zone or under it |
| `parent_domain` | its host is the domain or under it. Every other host of the domain gets the cookie too |

An API on another site never gets the cookie. Use Bearer tokens there. A protected resource, such as an MCP server, takes Bearer tokens only.

A browser adds cookies to requests from other sites too, so a cookie token counts only when one of the app's pages sent the request. The rule covers every method, `GET` included:

- List the exact origin of every page that calls the API, with no wildcard and no path. Write an international host name in punycode. Pages on the API's own origin count for reads, listed or not, in a browser that sends `Sec-Fetch-Site`: it sends no `Origin` and says `same-origin`.
- A page on another origin than the API sends `X-Passflow-CSRF: 1` with `credentials: "include"`, reads included. The API's CORS configuration must allow credentials and that header. Links, images, `EventSource` and `WebSocket` from another origin cannot send that header and get 403.
- A 403 without a challenge means that the origin is not listed or the header is missing. Do not sign the user out.

With `sub_zone` and `parent_domain`, another host there can plant a cookie with its own user's token. What your user writes can then land in the attacker's account, so trust every host there.

Send `Cache-Control: private` or `no-store` on answers that depend on the user. A shared cache may store the answer to a cookie request, which it may not do by default for `Authorization`.

## Refresh for a BFF backend

The backend of a `bff` app that delivers its tokens by cookie signs each refresh with the client secret. `NewRefreshHandler` does that: it relays the browser's request to Passflow and relays the answer with the new cookies. The browser's whole `Cookie` header goes to Passflow, the app's other cookies included.

```go
refresh, err := auth.NewRefreshHandler(auth.RefreshConfig{
	PassflowURL:  "https://auth.example.com",
	AppID:        "7f3a9c21d4b8e6",
	ClientSecret: secret, // keep it on the server
})
if err != nil {
	log.Fatal(err)
}

mux.Handle("POST /auth/refresh", refresh)        // net/http
router.POST("/auth/refresh", gin.WrapH(refresh)) // Gin
```

Mount it at `/auth/refresh` on the app's own host. The browser sends the refresh cookie only to paths under `/auth` of the host that set it.

The helper covers the refresh only. Sign-in and logout go through the same host too, so that the browser gets the cookies there: pass those `/auth` calls on to Passflow without a signature, and relay `Cookie`, `Origin`, `Sec-Fetch-Site`, `X-Passflow-CSRF` and the answer's `Set-Cookie` headers unchanged.

- **Statuses.** Passflow's status and body reach the browser as they are. A 502 means that Passflow gave no usable answer. A 502 changes no cookie, but Passflow may have used the refresh token. It accepts that token again for 60 seconds by default, so retry within a minute. After that, or at once when the session is bound to a device key, the retry can fail and the user signs in again. A 500 means that middleware before the handler consumed the request's body: Passflow was not called.
- **Client address.** Passflow gets the address in `r.RemoteAddr`. Behind a proxy that is the proxy's address, so set `ClientIP` to return the browser's. Never return the first `X-Forwarded-For` entry unchecked, because the browser can write it. The proxy must write the header itself or append the address it saw on its own connection. One that passes on the caller's header unchanged proves nothing.
- **Trust in Passflow.** Passflow believes the address when it trusts the backend. By default it trusts loopback and private addresses. For a backend on a public address, set `TRUSTED_PROXY_IPS` on the Passflow server to that address and the proxies already in front of Passflow: the variable replaces the default list. Passflow skips an address in that list, so users on private addresses, and local development, are recorded under the backend's address until the list names only your proxies.

## Responses and CORS

| Situation | Status | `WWW-Authenticate` |
|---|---|---|
| No token, or not a `Bearer` token | 401 | `Bearer` |
| Invalid or expired token | 401 | `Bearer error="invalid_token"` |
| Token below the required level | 401 | `Bearer error="insufficient_user_authentication", acr_values="2"` |
| Authentication too old | 401 | `Bearer error="insufficient_user_authentication", max_age=300` |
| Cookie token from a page that is not allowed | 403 | none |
| Key set unavailable | 503 | none |

Every rejection carries `Cache-Control: no-store` and an empty body. Nothing from the token, the request or the key set URL appears in any error or response. The package logs one thing, once per verifier through `log/slog`: a request had the app's cookie of another layout. The package-level `Require` without an `Authenticate` upstream answers 500, because that is a wiring mistake and neither a challenge nor a plain 401 would be true.

The browser SDK acts only on the step-up challenge: it upgrades the session and replays the request. A plain 401 and a 503 reach your code unchanged. The responses stay distinct because no dialog can fix an expired token, and an outage is not a bad token.

A browser on another origin can read the challenge only if the response names the header, and `*` does not cover it on a credentialed request. Without it the SDK sees a bare 401 and cannot start the step-up, so add `auth.CORSExposedHeaders()` to your CORS configuration:

```go
cors.Options{
	AllowedOrigins:   []string{"https://app.example.com"},
	AllowCredentials: true,
	ExposedHeaders:   auth.CORSExposedHeaders(), // adds WWW-Authenticate, keeps any you pass in
}
```

## Key set behaviour

The key set URL is `{Issuer}/.well-known/jwks.json`, Passflow's fixed path, and the OIDC discovery document is not fetched. Set `Config.JWKSURL` when your deployment publishes another one. The URL must use `https`, except for a loopback host or when `AllowInsecureJWKSURL` is set. The snippet below shows a custom `JWKSURL` and the cache options with their defaults:

```go
auth.Config{
	JWKSURL: "https://keys.example.com/passflow/jwks.json", // default: Issuer + "/.well-known/jwks.json"
	JWKS: auth.JWKSOptions{
		MinRefreshInterval: 30 * time.Second, // at most one background refresh, unknown-kid fetch or retry per interval
		MaxAge:             10 * time.Minute, // a set this old starts a background refresh and keeps answering
		MaxStale:           time.Hour,        // how long a stale set is trusted after the last success
		MaxBytes:           1 << 20,          // response body cap
	},
}
```

- A key is looked up by `kid` and by the key type its algorithm requires. An unknown `kid` causes at most one refetch per `MinRefreshInterval`, and a bad signature never causes one.
- A set older than `MaxAge` keeps answering while a background refresh runs, so a hanging key set endpoint delays no request whose key is in the set. The cost is that a key removed from the set can verify for the length of one more fetch. A request waits for a fetch only when there is no set, when the set is past `MaxStale`, or when its `kid` is not in the set. It joins a fetch already in flight, and it never causes a second one.
- A reload counts only when all of it succeeds: status 200, a body within `MaxBytes`, a JSON key set, and every usable key checked (public, members in canonical base64url, RSA of at least 2048 bits with an odd exponent from 3 to 2^31-1, or P-256 with 32-byte coordinates, no duplicate `kid`). A key that carries private material fails the reload. Anything else is one failed attempt, and a working set stays in place.
- While reloads fail or hang, the stale set is trusted until `MaxStale` after the last successful fetch. After that, every request gets a 503 until a reload succeeds.
- A 503 never carries a challenge, so a key rotation during an outage does not look like a bad token.

The Node package, `@passflow/node`, applies the same rules with the same defaults, in milliseconds.

**Rotation window.** A token signed by a key published less than `MinRefreshInterval` after the previous fetch attempt is rejected as `key_unknown` until the gate opens, at most 30 seconds per instance. Passflow signs with one key today, so only a deployment that rotates keys needs to call `verifier.Refresh(ctx)` from its rotation hook, once the new key is published. `Refresh` ignores the gate and returns the result of a fetch that starts after the call, so a nil error means the new key is in the set. If a fetch is already in flight, `Refresh` waits for it first and ignores its result:

```go
if err := verifier.Refresh(ctx); err != nil {
	log.Printf("key set reload failed: %v", err) // the previous key set stays in place
}
```

## Releases, the mirror and the license

A release is two tags in the Passflow repository, pushed in this order:

1. `sdk/go/passflow-go/vX.Y.Z`, which the mirror workflow publishes here as `vX.Y.Z`.
2. `sdk/go/passflow-go/auth/authgin/vX.Y.Z`, published as `auth/authgin/vX.Y.Z`, after the Go proxy lists the first tag.

The order matters because `authgin/go.mod` requires a core version that must already exist, and the workflow checks that requirement against the proxy and fails the run if it does not resolve.

This repository is a read-only mirror: each commit here is a snapshot published from the Passflow source repository, and pull requests are not merged here because the next sync would overwrite them. To report a problem or ask for a change, email [support@passflow.cloud](mailto:support@passflow.cloud).

The module is MIT licensed, as [LICENSE](LICENSE) states, and that license is separate from the Passflow server's.
