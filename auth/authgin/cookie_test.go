package authgin_test

import (
	"crypto/rand"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/usepassflow/go/auth"
	"github.com/usepassflow/go/auth/authgin"
)

func TestAuthgin_CookieRoute(t *testing.T) {
	const page = "https://app.example.com"
	v, sign := ginTestVerifier(t, &auth.CookieConfig{AppID: "app-1", Origins: []string{page}})
	engine := gin.New()
	engine.GET("/invoices", authgin.Authenticate(v), authgin.Require(auth.AAL2), func(c *gin.Context) {
		claims, ok := authgin.Claims(c)
		if !ok || claims.Subject != "gin-user" || !claims.VerifiedBy(v) {
			t.Error("Gin did not expose the verified cookie claims")
		}
		c.String(200, "protected")
	})
	token := sign("2", 1700000000)
	for _, row := range []struct {
		origin string
		status int
		body   string
	}{
		{page, 200, "protected"}, {"https://outside.example", 403, ""},
	} {
		t.Run(row.origin, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/invoices", nil)
			r.AddCookie(&http.Cookie{Name: "__Host-Http-pf_at_app-1", Value: token})
			r.Header.Set("Origin", row.origin)
			r.Header.Set("X-Passflow-CSRF", "1")
			w := httptest.NewRecorder()
			engine.ServeHTTP(w, r)
			if w.Code != row.status || w.Body.String() != row.body {
				t.Errorf("got %d %q, want %d %q", w.Code, w.Body.String(), row.status, row.body)
			}
			if row.status == 403 && (w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("WWW-Authenticate") != "") {
				t.Error("CSRF refusal has unexpected headers")
			}
		})
	}
}

func TestAuthgin_RefreshMount(t *testing.T) {
	const (
		requestBody  = "{ \"refresh_challenge\" : \"proof\" }"
		responseBody = "{\"refresh_challenge\":\"next\"}"
		cookie       = "pf_rt_app-1=rotated; Path=/auth; HttpOnly"
	)
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != requestBody || r.Method != http.MethodPost || r.URL.Path != "/auth/refresh" {
			t.Error("unexpected upstream refresh request")
		}
		if r.Header.Get("Cookie") != "pf_rt_app-1=previous" || r.Header.Get("X-Passflow-CSRF") != "1" {
			t.Error("Gin refresh mount lost request headers")
		}
		w.Header().Add("Set-Cookie", cookie)
		_, _ = io.WriteString(w, responseBody)
	}))
	defer upstream.Close()
	refresh, err := auth.NewRefreshHandler(auth.RefreshConfig{PassflowURL: upstream.URL, AppID: "app-1", ClientSecret: base64.StdEncoding.EncodeToString(secret[:])})
	if err != nil {
		t.Fatal(err)
	}
	engine := gin.New()
	engine.POST("/auth/refresh", gin.WrapH(refresh))
	r := httptest.NewRequest("POST", "/auth/refresh", strings.NewReader(requestBody))
	r.Header.Set("Cookie", "pf_rt_app-1=previous")
	r.Header.Set("X-Passflow-CSRF", "1")
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, r)
	if w.Code != 200 || w.Body.String() != responseBody || w.Header().Get("Set-Cookie") != cookie || w.Header().Get("Cache-Control") != "no-store" {
		t.Error("Gin did not relay the upstream refresh response")
	}
}
