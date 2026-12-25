package auth_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/usepassflow/go/auth"
)

const (
	hostCookie       = "__Host-Http-pf_at_app-1"
	sharedCookie     = "pf_at_app-1"
	refreshCookie    = "pf_rt_app-1"
	pageOrigin       = "https://app.example.com"
	missingChallenge = "Bearer"
	invalidChallenge = `Bearer error="invalid_token"`
)

func withCookies(cfg *auth.Config) {
	cfg.Cookie = &auth.CookieConfig{AppID: "app-1", Origins: []string{pageOrigin}}
}

func cookiePage(header string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/protected", nil)
	r.Header.Set("Cookie", header)
	r.Header.Set("Origin", pageOrigin)
	r.Header.Set("X-Passflow-CSRF", "1")
	return r
}

func serveCookie(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// Only non-navigation policies apply to the SDK.
func TestAuthenticate_CSRFCorpus(t *testing.T) {
	var vectors struct {
		Version  int
		Header   string
		Policies map[string]struct {
			Origins    []string
			Navigation bool
		}
		Cases []struct {
			Name, Method string
			Headers      map[string]string
			Allowed      map[string]bool
		}
	}
	raw, err := os.ReadFile("testdata/corpus/csrf_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if vectors.Version != 1 || vectors.Header != "X-Passflow-CSRF" || len(vectors.Cases) == 0 {
		t.Fatal("unexpected CSRF corpus")
	}
	key := generateTestKey(t, "EC", "cookie-csrf", 0)
	h := newJWKSHarness(t, key)
	token := signToken(t, key, happyClaims(), nil)
	policies := 0
	for name, policy := range vectors.Policies {
		if policy.Navigation {
			continue
		}
		policies++
		v := h.verifier(t, func(cfg *auth.Config) {
			withCookies(cfg)
			cfg.Cookie.Origins = policy.Origins
		})
		for _, row := range vectors.Cases {
			t.Run(name+"/"+row.Name, func(t *testing.T) {
				allow, ok := row.Allowed[name]
				if !ok {
					t.Fatal("missing policy expectation")
				}
				r := httptest.NewRequest(row.Method, "/protected", nil)
				for k, val := range row.Headers {
					r.Header.Set(k, val)
				}
				r.AddCookie(&http.Cookie{Name: hostCookie, Value: token})
				w := serveCookie(v.Authenticate(okHandler()), r)
				if allow {
					equal(t, w.Code, 200)
				} else {
					assertRejected(t, w, 403, "")
					equal(t, w.Body.Len(), 0)
				}
			})
		}
	}
	if policies == 0 {
		t.Fatal("missing non-navigation policy")
	}
}

// Exercise both sides of the public origin comparison.
func TestAuthenticate_OriginCorpus(t *testing.T) {
	var vectors struct {
		Cases []struct {
			ID, Input string
			Canonical *string
		}
	}
	loadCorpus(t, "origins.json", 1, &vectors)
	if len(vectors.Cases) == 0 {
		t.Fatal("empty origin corpus")
	}
	key := generateTestKey(t, "EC", "cookie-origin", 0)
	h := newJWKSHarness(t, key)
	token := signToken(t, key, happyClaims(), nil)
	for _, row := range vectors.Cases {
		t.Run(row.ID, func(t *testing.T) {
			config := func(origin string) auth.Config {
				return auth.Config{Issuer: "https://auth.example.com", Audiences: []string{"app-1"}, JWKSURL: h.server.URL, Now: h.now,
					Cookie: &auth.CookieConfig{AppID: "app-1", Origins: []string{origin}}}
			}
			check := func(v *auth.Verifier, origin string, status int) {
				t.Helper()
				r := cookiePage(hostCookie + "=" + token)
				r.Header.Set("Origin", origin)
				w := serveCookie(v.Authenticate(okHandler()), r)
				equal(t, w.Code, status)
			}
			v, err := auth.NewVerifier(config(row.Input))
			if row.Canonical == nil {
				if err == nil || !strings.Contains(err.Error(), "config cookie_origins") {
					t.Fatal("invalid origin did not produce a cookie_origins error")
				}
				if row.Input != "" && strings.Contains(err.Error(), row.Input) && len(row.Input) > 1 {
					t.Error("configuration error exposed the input")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			check(v, *row.Canonical, 200)
			canonical, err := auth.NewVerifier(config(*row.Canonical))
			if err != nil {
				t.Fatal(err)
			}
			check(canonical, row.Input, 200)
		})
	}
}

type cookieVector struct {
	ID      string
	Cookie  []string
	Access  map[string]*string
	Refresh string
}

func cookieVectors(t testing.TB) []cookieVector {
	t.Helper()
	var v struct{ Cases []cookieVector }
	loadCorpus(t, "cookies.json", 1, &v)
	if len(v.Cases) == 0 {
		t.Fatal("empty cookie corpus")
	}
	return v.Cases
}

// Each placeholder becomes a different subject, so taking the wrong
// cookie fails even if it contains another valid access token.
func TestAuthenticate_AccessCookieCorpus(t *testing.T) {
	key := generateTestKey(t, "EC", "cookie-picker", 0)
	h := newJWKSHarness(t, key)
	a, b := happyClaims(), happyClaims()
	a["sub"], b["sub"] = "token-a", "token-b"
	tokens := strings.NewReplacer("token-a", signToken(t, key, a, nil), "token-b", signToken(t, key, b, nil))
	rows := cookieVectors(t)
	for _, layout := range []string{"single_host", "sub_zone", "parent_domain"} {
		v := h.verifier(t, func(cfg *auth.Config) { withCookies(cfg); cfg.Cookie.Layout = layout })
		for _, row := range rows {
			t.Run(layout+"/"+row.ID, func(t *testing.T) {
				want, ok := row.Access[layout]
				if !ok {
					t.Fatal("missing layout expectation")
				}
				r := cookiePage("")
				r.Header.Del("Cookie")
				for _, line := range row.Cookie {
					r.Header.Add("Cookie", tokens.Replace(line))
				}
				seen := ""
				w := serveCookie(v.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if c, ok := auth.ClaimsFromContext(r.Context()); ok {
						seen = c.Subject
					}
					w.WriteHeader(200)
				})), r)
				if want == nil {
					assertRejected(t, w, 401, missingChallenge)
					equal(t, seen, "")
				} else {
					equal(t, w.Code, 200)
					equal(t, seen, *want)
				}
			})
		}
	}
	v := h.verifier(t, withCookies)
	for _, row := range []struct{ parts, status int }{{3000, 200}, {3001, 401}} {
		r := cookiePage(strings.Repeat("other=x; ", row.parts-1) + hostCookie + "=" + tokens.Replace("token-a"))
		equal(t, serveCookie(v.Authenticate(okHandler()), r).Code, row.status)
	}
}

// Bearer and cookie authentication do not have the same audience rule.
func TestAuthenticate_CredentialPrecedence(t *testing.T) {
	key := generateTestKey(t, "EC", "cookie-precedence", 0)
	h := newJWKSHarness(t, key)
	v := h.verifier(t, func(cfg *auth.Config) { withCookies(cfg); cfg.Audiences = []string{"app-1", "app-2"} })
	off := h.verifier(t, nil)
	appToken := signToken(t, key, happyClaims(), nil)
	claims := happyClaims()
	claims["aud"] = []string{"app-2"}
	otherToken := signToken(t, key, claims, nil)
	for _, row := range []struct {
		name, authorization, cookie string
		foreign, disabled           bool
		status                      int
		challenge                   string
	}{
		{"Bearer skips CSRF and keeps its audience rule", "Bearer " + otherToken, hostCookie + "=" + appToken, true, false, 200, ""},
		{"invalid Bearer does not fall back", "Bearer broken", hostCookie + "=" + appToken, false, false, 401, invalidChallenge},
		{"another scheme uses the cookie", "Basic abc", hostCookie + "=" + appToken, false, false, 200, ""},
		{"empty Bearer uses the cookie", "Bearer", hostCookie + "=" + appToken, false, false, 200, ""},
		{"cookie requires its app audience", "", hostCookie + "=" + otherToken, false, false, 401, invalidChallenge},
		{"default verifier ignores cookies", "", hostCookie + "=" + appToken, false, true, 401, missingChallenge},
		{"CSRF headers alone are not credentials", "", "", false, false, 401, missingChallenge},
	} {
		t.Run(row.name, func(t *testing.T) {
			r := cookiePage(row.cookie)
			r.Header.Set("Authorization", row.authorization)
			if row.foreign {
				r.Header.Set("Origin", "https://outside.example")
			}
			verifier := v
			if row.disabled {
				verifier = off
			}
			w := serveCookie(verifier.Authenticate(okHandler()), r)
			if row.status == 200 {
				equal(t, w.Code, 200)
			} else {
				assertRejected(t, w, row.status, row.challenge)
			}
		})
	}
	if _, err := auth.BearerToken(cookiePage(hostCookie + "=" + appToken)); err == nil {
		t.Error("BearerToken accepted a cookie")
	}
}

// The wrong-layout diagnostic is server-side, redacted and emitted once.
func TestAuthenticate_WrongLayoutDiagnostic(t *testing.T) {
	var logs bytes.Buffer
	saved := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(saved) })
	key := generateTestKey(t, "EC", "cookie-warning", 0)
	h := newJWKSHarness(t, key)
	v := h.verifier(t, withCookies)
	token := signToken(t, key, happyClaims(), nil)
	const marker = "wrong-layout-canary"
	wrong := sharedCookie + "=" + marker
	for _, r := range []*http.Request{cookiePage(wrong + "; " + hostCookie + "=" + token), cookiePage(wrong)} {
		if !strings.Contains(r.Header.Get("Cookie"), hostCookie) {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		equal(t, serveCookie(v.Authenticate(okHandler()), r).Code, 200)
	}
	equal(t, logs.Len(), 0)
	for range 2 {
		w := serveCookie(v.Authenticate(okHandler()), cookiePage(wrong))
		assertRejected(t, w, 401, missingChallenge)
		if strings.Contains(w.Body.String(), marker) || strings.Contains(w.Body.String(), "CookieConfig.Layout") {
			t.Error("response contains diagnostic or cookie value")
		}
	}
	equal(t, strings.Count(logs.String(), "\n"), 1)
	if !strings.Contains(logs.String(), "CookieConfig.Layout") || strings.Contains(logs.String(), marker) || strings.Contains(logs.String(), token) {
		t.Error("expected a redacted layout diagnostic")
	}
}

// Check precedence over parsing via the response, and over key
// resolution via the traffic observed by the JWKS endpoint.
func TestAuthenticate_CSRFRefusesBeforeTokenVerification(t *testing.T) {
	key := generateTestKey(t, "EC", "cookie-csrf-order", 0)
	h := newJWKSHarness(t, key)
	v := h.verifier(t, withCookies)
	token := signToken(t, key, happyClaims(), nil)
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("refused request reached protected handler") })
	for _, raw := range []string{"not-a-token", token} {
		r := cookiePage(hostCookie + "=" + raw)
		r.Header.Set("Origin", "https://outside.example")
		w := serveCookie(v.Authenticate(next), r)
		assertRejected(t, w, 403, "")
		equal(t, len(w.Header().Values("WWW-Authenticate")), 0)
		equal(t, w.Body.Len(), 0)
		equal(t, h.count.Load(), int64(0))
	}
}

func TestAuthenticate_RepeatedCSRFHeaders(t *testing.T) {
	key := generateTestKey(t, "EC", "cookie-repeated", 0)
	h := newJWKSHarness(t, key)
	v := h.verifier(t, withCookies)
	token := signToken(t, key, happyClaims(), nil)
	for _, row := range []struct {
		name, header string
		values       []string
		status       int
	}{
		{"joined none", "Sec-Fetch-Site", []string{"none, none"}, 403},
		{"repeated none", "Sec-Fetch-Site", []string{"none", "none"}, 403},
		{"repeated Origin", "Origin", []string{pageOrigin, pageOrigin}, 403},
		{"custom marker with comma", "X-Passflow-CSRF", []string{"a,b"}, 200},
		{"comma-only custom marker", "X-Passflow-CSRF", []string{","}, 200},
		{"repeated empty custom marker", "X-Passflow-CSRF", []string{"", ""}, 200},
	} {
		t.Run(row.name, func(t *testing.T) {
			r := cookiePage(hostCookie + "=" + token)
			r.Header.Del(row.header)
			for _, value := range row.values {
				r.Header.Add(row.header, value)
			}
			w := serveCookie(v.Authenticate(okHandler()), r)
			if row.status == 403 {
				assertRejected(t, w, 403, "")
				equal(t, w.Body.Len(), 0)
			} else {
				equal(t, w.Code, 200)
			}
		})
	}
}

// Cookie authentication preserves the established challenges.
func TestAuthenticate_CookieFailureResponses(t *testing.T) {
	key := generateTestKey(t, "EC", "cookie-errors", 0)
	for _, row := range []struct {
		name, claim string
		value       any
		mode        string
		status      int
		challenge   string
	}{
		{"expired", "exp", 1699990000, "", 401, invalidChallenge},
		{"low assurance", "acr", "1", "aal", 401, `Bearer error="insufficient_user_authentication", acr_values="2"`},
		{"stale login", "auth_time", 1699999699, "fresh", 401, `Bearer error="insufficient_user_authentication", max_age=300`},
		{"unavailable key set", "", nil, "outage", 503, ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			h := newJWKSHarness(t, key)
			v := h.verifier(t, withCookies)
			guard := v.Authenticate
			switch row.mode {
			case "aal":
				guard = v.Require(auth.AAL2)
			case "fresh":
				guard = v.RequireFresh(5 * time.Minute)
			case "outage":
				h.respond(503, nil)
			}
			claims := happyClaims()
			if row.claim != "" {
				claims[row.claim] = row.value
			}
			r := cookiePage(hostCookie + "=" + signToken(t, key, claims, nil))
			assertRejected(t, serveCookie(guard(okHandler()), r), row.status, row.challenge)
		})
	}
}

func TestAuthenticate_ReusesCookieClaimsInRequire(t *testing.T) {
	key := generateTestKey(t, "EC", "cookie-reuse", 0)
	h := newJWKSHarness(t, key)
	v := h.verifier(t, withCookies)
	token := signToken(t, key, happyClaims(), nil)
	chain := v.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		first, ok := auth.ClaimsFromContext(r.Context())
		if !ok || !first.VerifiedBy(v) {
			t.Error("missing verified claims")
		}
		r.Header.Set("Origin", "https://outside.example")
		r.Header.Set("Cookie", hostCookie+"=not-a-token")
		v.Require(auth.AAL2)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			second, _ := auth.ClaimsFromContext(r.Context())
			if second != first {
				t.Error("Require did not reuse the verified claims")
			}
			w.WriteHeader(200)
		})).ServeHTTP(w, r)
	}))
	equal(t, serveCookie(chain, cookiePage(hostCookie+"="+token)).Code, 200)
}

// A verifier owns its origin policy, and resource registrations stay Bearer-only.
func TestCookieConfig_OriginListAndProtectedResource(t *testing.T) {
	key := generateTestKey(t, "EC", "cookie-config", 0)
	h := newJWKSHarness(t, key)
	origins := []string{pageOrigin}
	v := h.verifier(t, func(cfg *auth.Config) { withCookies(cfg); cfg.Cookie.Origins = origins })
	origins[0] = "https://outside.example"
	token := signToken(t, key, happyClaims(), nil)
	handler := v.Authenticate(okHandler())
	r := cookiePage(hostCookie + "=" + token)
	equal(t, serveCookie(handler, r).Code, 200)
	r.Header.Set("Origin", origins[0])
	assertRejected(t, serveCookie(handler, r), 403, "")

	cfg := auth.Config{Issuer: "https://auth.example.com", JWKSURL: h.server.URL}
	resource := auth.ProtectedResourceConfig{Resource: "https://api.example/mcp"}
	if _, err := auth.NewProtectedResource(cfg, resource); err != nil {
		t.Fatal(err)
	}
	withCookies(&cfg)
	if _, err := auth.NewProtectedResource(cfg, resource); err == nil || !strings.Contains(err.Error(), "config cookie") || strings.Contains(err.Error(), "config cookie_") {
		t.Fatal("expected an error naming the cookie option")
	}
}
