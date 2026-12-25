package auth

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	refreshPath             = "/auth/refresh"
	refreshTimeout          = 10 * time.Second
	maxRefreshRequestBytes  = 64 << 10 // the server's own limit for /auth
	maxRefreshResponseBytes = 1 << 20
)

var (
	// relayedRequestHeaders are the only headers of the browser that reach Passflow. Authorization is
	// left out because the server would read that token first.
	relayedRequestHeaders = []string{
		"Cookie", headerOrigin, headerSecFetchSite, headerCSRF,
		"Content-Type", "Accept-Language", "User-Agent",
		"X-Passflow-DeviceID", "X-Passflow-DeviceType", "X-Passflow-Device-Proof", "Secure-Session-Response",
	}
	relayedResponseHeaders = []string{"Content-Type", "Retry-After", "Secure-Session-Challenge"}

	// ambiguousURLPattern matches what URL parsers read in different ways: a query, a fragment,
	// userinfo, an escape, a backslash, whitespace, control characters and dot segments.
	ambiguousURLPattern = regexp.MustCompile(`[?#@%\\\s\pZ\p{Cc}]|/\.\.?(?:/|$)`)
)

// RefreshConfig describes the backend of one BFF app.
type RefreshConfig struct {
	// PassflowURL is the base URL of the Passflow server. https, or http on a loopback host. Final
	// slashes are ignored.
	PassflowURL string
	// AppID is the Passflow application ID.
	AppID string
	// ClientSecret signs the refresh. It is never sent.
	ClientSecret string
	// HTTPClient calls Passflow. Optional. Redirects are never followed, and its cookie jar is not
	// used: a jar would send one user's cookies with another user's request.
	HTTPClient *http.Client
	// ClientIP returns the browser's address, for a backend behind a proxy: one bare IP address.
	// Never return the first X-Forwarded-For entry unchecked, because the browser can write it.
	// Default: the address in r.RemoteAddr.
	ClientIP func(r *http.Request) string
}

// NewRefreshHandler returns the handler that refreshes the token cookies of a BFF app. Mount it at
// /auth/refresh on the app's own host, because the browser sends the refresh cookie only to paths
// under /auth. It signs the browser's request with the client secret, relays it to Passflow and
// relays the answer with its cookies. It answers 502 when Passflow gives no usable answer, and 500
// when middleware before it consumed the request's body.
//
// It validates the configuration and makes no network call. A rejection names the option
// (passflow_url, app_id, client_secret) without repeating the configured value.
func NewRefreshHandler(cfg RefreshConfig) (http.Handler, error) {
	if err := validatePassflowURL(cfg.PassflowURL); err != nil {
		return nil, err
	}
	if !cookieNamePattern.MatchString(cfg.AppID) {
		return nil, configError("app_id", "AppID is required and must be usable in a cookie name")
	}
	if cfg.ClientSecret == "" {
		return nil, configError("client_secret", "ClientSecret is required")
	}
	target := strings.TrimRight(cfg.PassflowURL, "/") + refreshPath
	secret := []byte(cfg.ClientSecret)
	client := noRedirectClient(cfg.HTTPClient)
	client.Jar = nil
	clientIP := cfg.ClientIP
	if clientIP == nil {
		clientIP = peerIP
	}

	// A closure, so that printing the handler cannot show the secret.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeRejection(w, http.StatusMethodNotAllowed, "")
			return
		}
		body, err := readRefreshBody(w, r)
		if err != nil {
			status := http.StatusBadRequest
			if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
				status = http.StatusRequestEntityTooLarge
			}
			writeRejection(w, status, "")
			return
		}
		if r.ContentLength > int64(len(body)) {
			// Middleware consumed the body. A refresh without it would lose a step-up proof with no error.
			writeRejection(w, http.StatusInternalServerError, "")
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), refreshTimeout)
		defer cancel()
		out, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
		if err != nil {
			writeRejection(w, http.StatusBadGateway, "")
			return
		}
		for _, name := range relayedRequestHeaders {
			if values := r.Header.Values(name); len(values) > 0 {
				out.Header[http.CanonicalHeaderKey(name)] = values
			}
		}
		timestamp := strconv.FormatInt(time.Now().Unix(), 10)
		out.Header.Set("X-Passflow-ClientID", cfg.AppID)
		out.Header.Set("X-Passflow-Timestamp", timestamp)
		out.Header.Set("Digest", refreshDigest(secret, timestamp, refreshToken(r, cfg.AppID), body))
		if ip := clientIP(r); isBareIP(ip) {
			out.Header.Set("X-Forwarded-For", ip)
		}

		answer, answerBody, err := callPassflow(client, out)
		if err != nil {
			writeRejection(w, http.StatusBadGateway, "")
			return
		}
		header := w.Header()
		for _, cookie := range answer.Header.Values("Set-Cookie") {
			header.Add("Set-Cookie", cookie)
		}
		for _, name := range relayedResponseHeaders {
			// An absent header becomes a nil entry, which also keeps net/http from guessing a Content-Type.
			header[name] = answer.Header.Values(name)
		}
		header.Set(headerCacheControl, noStore)
		w.WriteHeader(answer.StatusCode)
		_, _ = w.Write(answerBody)
	}), nil
}

// validatePassflowURL checks the raw text, because URL parsers differ on what it refuses. The error
// states the rule and never the URL.
func validatePassflowURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || ambiguousURLPattern.MatchString(raw) {
		return configError("passflow_url",
			"PassflowURL must be an absolute URL without userinfo, a query, a fragment, escapes or dot segments")
	}
	if _, ok := canonicalOrigin(u.Scheme + "://" + u.Host); !ok {
		return configError("passflow_url", "PassflowURL must start with http:// or https:// and a valid host and port")
	}
	if u.Scheme != "https" && !isLoopbackHost(u.Hostname()) {
		return configError("passflow_url", "PassflowURL must use https unless the host is loopback")
	}
	return nil
}

func readRefreshBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	return io.ReadAll(http.MaxBytesReader(w, r.Body, maxRefreshRequestBytes))
}

// refreshToken returns the app's refresh token when the request has exactly one cookie of its name.
// Another host of the domain can plant a second one, so of two neither is signed, and Passflow then
// refuses the request.
func refreshToken(r *http.Request, appID string) string {
	cookies := r.CookiesNamed("pf_rt_" + appID)
	if len(cookies) != 1 {
		return ""
	}
	return strings.TrimSpace(cookies[0].Value)
}

func refreshDigest(secret []byte, timestamp, token string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(timestamp + "\n" + token + "\n"))
	mac.Write(body)
	return "SHA-256=" + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// callPassflow returns an answer only when it is complete and can be relayed.
func callPassflow(client *http.Client, out *http.Request) (*http.Response, []byte, error) {
	answer, err := client.Do(out)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = answer.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(answer.Body, maxRefreshResponseBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if len(body) > maxRefreshResponseBytes || answer.StatusCode < 200 || answer.StatusCode/100 == 3 {
		return nil, nil, errors.New("passflow auth: unusable refresh answer")
	}
	return answer, body, nil
}

func peerIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr // proxy middleware may write an address without a port
	}
	return host
}

func isBareIP(text string) bool {
	addr, err := netip.ParseAddr(text)
	return err == nil && addr.Zone() == ""
}
