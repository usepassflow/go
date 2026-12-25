// Package auth protects HTTP endpoints with verified Passflow access tokens.
//
// A [Verifier] checks a token against one trust policy: issuer, audiences, token types and the
// issuer's key set. Its middleware then answers in one of three ways:
//
//   - An authentication failure is a 401 with a plain RFC 6750 challenge.
//   - Authentication that is too weak or too old is a 401 with the RFC 9470 step-up challenge.
//   - A key set that cannot be reached is a 503 with no challenge.
//
// The browser SDK acts only on the step-up challenge: it upgrades the session and replays the
// request. A plain 401 and a 503 reach the caller's code unchanged. The three stay distinct because
// no dialog can fix an expired token, and an outage is not a bad token.
//
// Two forms protect a route. The verifier methods take one line and authenticate on demand:
//
//	mux.Handle("GET /invoices", verifier.Require(auth.AAL2)(handler))
//
// The composable functions act on the claims an Authenticate upstream produced:
//
//	protected := verifier.Authenticate(auth.Require(auth.AAL2)(handler))
//
// [NewProtectedResource] makes the API an OAuth protected resource, such as an MCP server: it serves
// RFC 9728 metadata, its 401 and 403 challenges name that metadata, and RequireScopes checks the
// scopes of a token.
//
// A verified token's [Claims] carry its scope claim as Scopes and its tenants claim as Tenants, by
// tenant ID; [Claims.Roles] returns a tenant's roles.
//
// [Config.Cookie] also accepts the access token from the cookies of one app that delivers its tokens
// by cookie. A Bearer token still wins. A cookie token counts only on a request that a page on one
// of the app's origins sent, for every method, GET included. Any other gets a 403 with no challenge,
// which says nothing about the token. [NewRefreshHandler] refreshes the cookies of a BFF app.
//
// A browser on another origin can read the challenge only if the response exposes the header, so
// add [CORSExposedHeaders] to the CORS configuration. Without it the SDK sees a bare 401.
//
// No error, response, panic or log line carries anything from a token. The package logs one thing,
// once per verifier through [log/slog]: a request had the app's cookie of another layout.
package auth
