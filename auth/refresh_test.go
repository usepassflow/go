package auth_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/usepassflow/go/auth"
)

const upstreamBase = "https://auth.example.com"

func refreshSecret(t testing.TB) string {
	t.Helper()
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(secret[:])
}

func refreshHandler(t testing.TB, cfg auth.RefreshConfig) http.Handler {
	t.Helper()
	h, err := auth.NewRefreshHandler(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func refreshResponse(status int, headers http.Header, body io.ReadCloser) *http.Response {
	return &http.Response{StatusCode: status, Header: headers, Body: body}
}

func refreshRequest(method string, body io.Reader) *http.Request {
	return httptest.NewRequest(method, "https://app.example.com/auth/refresh?browser-only=yes", body)
}

func checkRefreshSignature(t testing.TB, r *http.Request, secret, wantToken, wantBody string, earliest int64) {
	t.Helper()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	equal(t, string(body), wantBody)
	stamp := r.Header.Get("X-Passflow-Timestamp")
	n, err := strconv.ParseInt(stamp, 10, 64)
	if err != nil || n < earliest || n > time.Now().Unix() {
		t.Errorf("timestamp %q is not a current Unix timestamp in seconds", stamp)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = fmt.Fprintf(mac, "%s\n%s\n", stamp, wantToken)
	_, _ = mac.Write(body)
	got := r.Header.Get("Digest")
	want := "SHA-256=" + base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(got), []byte(want)) {
		t.Error("upstream digest does not match the expected cookie and body")
	}
}

func TestRefreshHandler_RelaysAndSignsCookieCorpus(t *testing.T) {
	// Use a transport double so no HTTP parser drops the malformed
	// corpus bytes before the handler has a chance to select a cookie.
	secret := refreshSecret(t)
	const body = "{ \"challenge_id\" : \"step-up\" }\n"
	rows := append(cookieVectors(t),
		cookieVector{ID: "cookie-part-limit", Cookie: []string{strings.Repeat("other=x; ", 2999) + refreshCookie + "=token-a"}, Refresh: "token-a"},
		cookieVector{ID: "cookie-part-overflow", Cookie: []string{strings.Repeat("other=x; ", 3000) + refreshCookie + "=token-a"}},
	)
	for _, row := range rows {
		t.Run(row.ID, func(t *testing.T) {
			calls := 0
			start := time.Now().Unix()
			h := refreshHandler(t, auth.RefreshConfig{PassflowURL: upstreamBase, AppID: "app-1", ClientSecret: secret,
				HTTPClient: &http.Client{Transport: constructorTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					equal(t, r.Header.Values("Cookie"), asHeaderLines(row.Cookie))
					checkRefreshSignature(t, r, secret, row.Refresh, body, start)
					return refreshResponse(200, nil, http.NoBody), nil
				})},
			})
			r := refreshRequest("POST", strings.NewReader(body))
			for _, line := range row.Cookie {
				r.Header.Add("Cookie", line)
			}
			equal(t, serveCookie(h, r).Code, 200)
			equal(t, calls, 1)
		})
	}
}

func asHeaderLines(lines []string) []string {
	if len(lines) == 0 {
		return nil
	}
	return lines
}

func TestRefreshHandler_ForwardingAndResponseHeaders(t *testing.T) {
	secret := refreshSecret(t)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(upstreamBase + "/auth/refresh")
	if err != nil {
		t.Fatal(err)
	}
	jar.SetCookies(u, []*http.Cookie{{Name: "jar-only", Value: "previous-user"}})
	forward := http.Header{
		"Cookie":                  []string{refreshCookie + "=browser-refresh"},
		"Origin":                  []string{pageOrigin},
		"Sec-Fetch-Site":          []string{"same-site"},
		"X-Passflow-Csrf":         []string{"1"},
		"Content-Type":            []string{"application/json"},
		"Accept-Language":         []string{"en-AU", "uk"},
		"User-Agent":              []string{"test-browser"},
		"X-Passflow-Deviceid":     []string{"browser-device"},
		"X-Passflow-Devicetype":   []string{"browser"},
		"X-Passflow-Device-Proof": []string{"browser-proof"},
		"Secure-Session-Response": []string{"browser-response"},
	}
	setCookies := []string{
		hostCookie + "=new-access; Path=/; Secure; HttpOnly",
		refreshCookie + "=new-refresh; Path=/auth; Expires=Wed, 21 Oct 2099 07:28:00 GMT; Secure; HttpOnly",
	}
	upstreamHeaders := http.Header{
		"Set-Cookie":                  setCookies,
		"Content-Type":                []string{"application/json"},
		"Retry-After":                 []string{"59"},
		"Secure-Session-Challenge":    []string{"upstream-proof"},
		"Cache-Control":               []string{"public"},
		"Access-Control-Allow-Origin": []string{pageOrigin},
		"Www-Authenticate":            []string{"Bearer"},
		"X-Upstream-Only":             []string{"ignored"},
	}
	wantHeaders := http.Header{
		"Set-Cookie":               setCookies,
		"Content-Type":             []string{"application/json"},
		"Retry-After":              []string{"59"},
		"Secure-Session-Challenge": []string{"upstream-proof"},
		"Cache-Control":            []string{"no-store"},
	}
	const payload = "{ \"refresh_challenge\" : \"proof\" }"
	for _, row := range []struct {
		name, remoteAddr, clientIP string
		status                     int
	}{
		{"200", "192.0.2.50:4321", "192.0.2.50", 200},
		{"401", "192.0.2.50:4321", "192.0.2.50", 401},
		{"403", "192.0.2.50:4321", "192.0.2.50", 403},
		{"429", "192.0.2.50:4321", "192.0.2.50", 429},
		{"503", "192.0.2.50:4321", "192.0.2.50", 503},
		{"remote address without port", "203.0.113.5", "203.0.113.5", 200},
	} {
		t.Run(row.name, func(t *testing.T) {
			calls := 0
			start := time.Now().Unix()
			body := fmt.Sprintf("{\"upstream_status\":%d}", row.status)
			client := &http.Client{Jar: jar, Transport: constructorTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				equal(t, r.Method, "POST")
				equal(t, r.URL.String(), upstreamBase+"/auth/refresh")
				if r.Host != "" {
					equal(t, r.Host, "auth.example.com")
				}
				headers := r.Header.Clone()
				for _, name := range []string{"Digest", "X-Passflow-Timestamp"} {
					headers.Del(name)
				}
				want := forward.Clone()
				want.Set("X-Passflow-ClientID", "app-1")
				want.Set("X-Forwarded-For", row.clientIP)
				equal(t, headers, want)
				checkRefreshSignature(t, r, secret, "browser-refresh", payload, start)
				return refreshResponse(row.status, upstreamHeaders.Clone(), io.NopCloser(strings.NewReader(body))), nil
			})}
			h := refreshHandler(t, auth.RefreshConfig{PassflowURL: upstreamBase, AppID: "app-1", ClientSecret: secret, HTTPClient: client})
			r := refreshRequest("POST", strings.NewReader(payload))
			r.RemoteAddr = row.remoteAddr
			r.Host = "browser-only.example"
			r.Header = forward.Clone()
			for _, name := range []string{"Authorization", "X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "Forwarded", "Host", "X-Passflow-ClientID", "X-Passflow-Timestamp", "Digest", "X-Unrelated"} {
				r.Header.Set(name, "browser-value")
			}
			w := serveCookie(h, r)
			equal(t, calls, 1)
			equal(t, w.Code, row.status)
			equal(t, w.Body.String(), body)
			equal(t, w.Result().Header, wantHeaders)
			assertNoRefreshSecret(t, w, secret)
			cookies := jar.Cookies(u)
			if len(cookies) != 1 || cookies[0].Name != "jar-only" || cookies[0].Value != "previous-user" {
				t.Error("the caller's cookie jar changed")
			}
		})
	}
}

func TestRefreshHandler_URLAndClientIPCorpus(t *testing.T) {
	var vectors struct {
		URLs []struct {
			ID, Input string
			URL       *string
		} `json:"passflow_url"`
		IPs []struct {
			ID, Input string
			Sent      bool
		} `json:"client_ip"`
	}
	loadCorpus(t, "refresh.json", 1, &vectors)
	if len(vectors.URLs) == 0 || len(vectors.IPs) == 0 {
		t.Fatal("empty refresh corpus")
	}
	secret := refreshSecret(t)
	for _, row := range vectors.URLs {
		t.Run("url/"+row.ID, func(t *testing.T) {
			calls := 0
			h, err := auth.NewRefreshHandler(auth.RefreshConfig{PassflowURL: row.Input, AppID: "app-1", ClientSecret: secret,
				HTTPClient: &http.Client{Transport: constructorTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					if row.URL == nil {
						t.Fatal("transport called for invalid URL")
					}
					equal(t, r.URL.String(), *row.URL)
					return refreshResponse(200, nil, http.NoBody), nil
				})},
			})
			equal(t, calls, 0)
			if row.URL == nil {
				requireRefreshConfigError(t, err, "config passflow_url", secret, row.Input)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			equal(t, serveCookie(h, refreshRequest("POST", nil)).Code, 200)
			equal(t, calls, 1)
		})
	}
	for _, row := range vectors.IPs {
		t.Run("ip/"+row.ID, func(t *testing.T) {
			calls := 0
			h := refreshHandler(t, auth.RefreshConfig{PassflowURL: upstreamBase, AppID: "app-1", ClientSecret: secret,
				ClientIP: func(*http.Request) string { return row.Input },
				HTTPClient: &http.Client{Transport: constructorTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					var want []string
					if row.Sent {
						want = []string{row.Input}
					}
					equal(t, r.Header.Values("X-Forwarded-For"), want)
					equal(t, r.Header.Get("Forwarded"), "")
					equal(t, r.Header.Get("Content-Type"), "")
					return refreshResponse(200, nil, http.NoBody), nil
				})},
			})
			r := refreshRequest("POST", nil)
			r.Header.Set("X-Forwarded-For", "198.51.100.25")
			r.Header.Set("Forwarded", "for=198.51.100.25")
			equal(t, serveCookie(h, r).Code, 200)
			equal(t, calls, 1)
		})
	}
}

func requireRefreshConfigError(t testing.TB, err error, option, secret, input string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), option) {
		t.Fatalf("expected constructor error naming %s", option)
	}
	if strings.Contains(err.Error(), secret) || (len(input) > 1 && strings.Contains(err.Error(), input)) {
		t.Error("constructor error exposed a configuration value")
	}
}

func TestRefreshHandler_RejectsInvalidAppOrSecret(t *testing.T) {
	secret := refreshSecret(t)
	for _, row := range []struct{ name, app, clientSecret, option string }{
		{"empty app", "", secret, "config app_id"},
		{"invalid app", "app id invalid", secret, "config app_id"},
		{"empty secret", "app-1", "", "config client_secret"},
	} {
		t.Run(row.name, func(t *testing.T) {
			_, err := auth.NewRefreshHandler(auth.RefreshConfig{PassflowURL: upstreamBase, AppID: row.app, ClientSecret: row.clientSecret})
			requireRefreshConfigError(t, err, row.option, secret, row.app)
		})
	}
}

func assertNoRefreshSecret(t testing.TB, w *httptest.ResponseRecorder, secret string) {
	t.Helper()
	if strings.Contains(w.Body.String(), secret) || strings.Contains(fmt.Sprint(w.Result().Header), secret) {
		t.Error("refresh response exposed the secret")
	}
}

func assertLocalRefreshFailure(t testing.TB, w *httptest.ResponseRecorder, status int, secret string) {
	t.Helper()
	equal(t, w.Code, status)
	equal(t, w.Body.Len(), 0)
	equal(t, w.Header().Get("Cache-Control"), "no-store")
	equal(t, len(w.Header().Values("Set-Cookie")), 0)
	assertNoRefreshSecret(t, w, secret)
}

func TestRefreshHandler_RequestLimits(t *testing.T) {
	secret := refreshSecret(t)
	const max = 65536
	for _, row := range []struct {
		name, method  string
		body          io.Reader
		status, calls int
		consumeBody   bool
	}{
		{"GET", "GET", nil, 405, 0, false},
		{"PUT", "PUT", nil, 405, 0, false},
		{"oversize", "POST", strings.NewReader(strings.Repeat("x", max+1)), 413, 0, false},
		{"body at limit", "POST", strings.NewReader(strings.Repeat("x", max)), 200, 1, false},
		{"truncated request", "POST", io.MultiReader(strings.NewReader("{"), iotest.ErrReader(io.ErrUnexpectedEOF)), 400, 0, false},
		{"consumed request body", "POST", strings.NewReader("{}"), 500, 0, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			calls := 0
			h := refreshHandler(t, auth.RefreshConfig{PassflowURL: upstreamBase, AppID: "app-1", ClientSecret: secret,
				HTTPClient: &http.Client{Transport: constructorTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					if row.calls == 0 {
						t.Fatal("sent a request to Passflow")
					}
					body, err := io.ReadAll(r.Body)
					if err != nil {
						t.Fatal(err)
					}
					equal(t, len(body), max)
					return refreshResponse(200, nil, http.NoBody), nil
				})},
			})
			r := refreshRequest(row.method, row.body)
			if row.consumeBody {
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					t.Fatal(err)
				}
			}
			w := serveCookie(h, r)
			equal(t, calls, row.calls)
			if row.status == 200 {
				equal(t, w.Code, 200)
				return
			}
			assertLocalRefreshFailure(t, w, row.status, secret)
			if row.status == 405 {
				equal(t, w.Header().Get("Allow"), "POST")
			}
		})
	}
}

func TestRefreshHandler_UpstreamFailureKeepsCookies(t *testing.T) {
	secret := refreshSecret(t)
	var logs bytes.Buffer
	saved := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(saved) })
	for _, row := range []struct {
		name           string
		status         int
		body           func() io.Reader
		transportError bool
	}{
		{"redirect", 307, func() io.Reader { return strings.NewReader("redirect") }, false},
		{"connection refused", 0, nil, true},
		{"truncated response", 200, func() io.Reader {
			return io.MultiReader(strings.NewReader("partial"), iotest.ErrReader(io.ErrUnexpectedEOF))
		}, false},
		{"oversize response", 200, func() io.Reader { return strings.NewReader(strings.Repeat("x", (1<<20)+1)) }, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			calls := 0
			h := refreshHandler(t, auth.RefreshConfig{PassflowURL: upstreamBase, AppID: "app-1", ClientSecret: secret,
				HTTPClient: &http.Client{Transport: constructorTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					if row.transportError {
						return nil, errors.New("connection refused: " + secret)
					}
					headers := make(http.Header)
					headers.Set("Set-Cookie", hostCookie+"=partial-answer")
					headers.Set("Location", "https://redirect.example/auth/refresh")
					if calls > 1 {
						return refreshResponse(200, nil, http.NoBody), nil
					}
					return refreshResponse(row.status, headers, io.NopCloser(row.body())), nil
				})},
			})
			assertLocalRefreshFailure(t, serveCookie(h, refreshRequest("POST", strings.NewReader("{}"))), 502, secret)
			equal(t, calls, 1)
		})
	}
	equal(t, logs.Len(), 0)
}

type refreshReader func([]byte) (int, error)

func (f refreshReader) Read(p []byte) (int, error) { return f(p) }

func TestRefreshHandler_DeadlineCoversReadingUpstreamBody(t *testing.T) {
	// Observe the upstream context during the read without waiting for
	// the deadline. Cancel the browser request at that point instead.
	secret := refreshSecret(t)
	r := refreshRequest("POST", strings.NewReader("{}"))
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	r = r.WithContext(ctx)
	start := time.Now()
	reads := 0
	h := refreshHandler(t, auth.RefreshConfig{PassflowURL: upstreamBase, AppID: "app-1", ClientSecret: secret,
		HTTPClient: &http.Client{Transport: constructorTransport(func(out *http.Request) (*http.Response, error) {
			body := refreshReader(func([]byte) (int, error) {
				reads++
				deadline, ok := out.Context().Deadline()
				if !ok || deadline.Before(start.Add(10*time.Second)) || deadline.After(time.Now().Add(10*time.Second)) {
					t.Error("upstream body read has no ten-second request deadline")
				}
				if err := out.Context().Err(); err != nil {
					t.Error("upstream context ended before response body read")
				}
				cancel()
				err := out.Context().Err()
				if err == nil {
					t.Error("upstream context did not observe browser cancellation")
					err = io.ErrUnexpectedEOF
				}
				return 0, err
			})
			return refreshResponse(200, http.Header{"Set-Cookie": []string{hostCookie + "=partial-answer"}}, io.NopCloser(body)), nil
		})},
	})
	assertLocalRefreshFailure(t, serveCookie(h, r), 502, secret)
	equal(t, reads, 1)
}
