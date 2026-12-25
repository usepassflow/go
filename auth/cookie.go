package auth

import (
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
)

const (
	layoutSingleHost   = "single_host"
	layoutSubZone      = "sub_zone"
	layoutParentDomain = "parent_domain"

	headerOrigin       = "Origin"
	headerSecFetchSite = "Sec-Fetch-Site"
	headerCSRF         = "X-Passflow-CSRF"
)

// cookieNamePattern is the token of RFC 6265, section 4.1.1.
var cookieNamePattern = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

// CookieConfig names the app whose access token cookie counts, and the pages that may use it.
type CookieConfig struct {
	// AppID is the Passflow application ID. It must be one of Config.Audiences.
	AppID string
	// Origins are the exact origins of the app's pages, such as "https://app.example.com".
	// At least one. No wildcard and no path.
	Origins []string
	// Layout is the app's cookie layout in Passflow: "single_host" (the default), "sub_zone" or
	// "parent_domain". It decides which cookie name is read.
	Layout string
}

// cookieAuth is a validated [CookieConfig].
type cookieAuth struct {
	appID     string
	layout    string
	name      string
	otherName string // the app's cookie in another layout: never a token, only the reason for the hint
	origins   []string
	hint      sync.Once
}

func newCookieAuth(cfg CookieConfig, audiences []string) (*cookieAuth, error) {
	if !cookieNamePattern.MatchString(cfg.AppID) || !slices.Contains(audiences, cfg.AppID) {
		return nil, configError("cookie_app_id", "Cookie.AppID must be one of Audiences and usable in a cookie name")
	}
	c := &cookieAuth{appID: cfg.AppID, layout: cfg.Layout}
	if c.layout == "" {
		c.layout = layoutSingleHost
	}
	switch c.layout {
	case layoutSingleHost, layoutSubZone, layoutParentDomain:
		c.name, c.otherName = accessCookieNames(c.layout, c.appID)
	default:
		return nil, configError("cookie_layout", "Cookie.Layout must be single_host, sub_zone or parent_domain")
	}
	if len(cfg.Origins) == 0 {
		return nil, configError("cookie_origins", "Cookie.Origins needs at least one origin")
	}
	for _, raw := range cfg.Origins {
		origin, ok := canonicalOrigin(raw)
		if !ok {
			return nil, configError("cookie_origins",
				"Cookie.Origins must hold exact http or https origins, without a wildcard or a path")
		}
		c.origins = append(c.origins, origin)
	}
	return c, nil
}

// accessCookieNames returns the name of the app's access cookie in a layout, and the name it has in
// the layouts that use the other one.
func accessCookieNames(layout, appID string) (name, otherName string) {
	plain := "pf_at_" + appID
	prefixed := "__Host-Http-" + plain
	if layout == layoutSingleHost {
		return prefixed, plain
	}
	return plain, prefixed
}

// token returns the access token of the app's cookie, or an empty string. The cookie of another
// layout is never read as a token, because another host of the domain can plant the plain name.
func (c *cookieAuth) token(r *http.Request) string {
	if cookie, err := r.Cookie(c.name); err == nil {
		return strings.TrimSpace(cookie.Value)
	}
	if other, err := r.Cookie(c.otherName); err == nil && strings.TrimSpace(other.Value) != "" {
		c.hint.Do(func() {
			slog.Warn(`[passflow] the request has the cookie of another layout: check CookieConfig.Layout (now "` +
				c.layout + `") against the app's cookie layout in Passflow`)
		})
	}
	return ""
}

// allowed reports whether a page on one of the configured origins sent the request. It is the rule
// of the Passflow server, the same for every method, GET included. An empty header counts as absent.
func (c *cookieAuth) allowed(r *http.Request) bool {
	site := joinedHeader(r, headerSecFetchSite)
	origin := joinedHeader(r, headerOrigin)
	custom := joinedHeader(r, headerCSRF) != ""
	switch {
	case site == "none" || strings.Contains(site, ","):
		return false
	case origin != "":
		// "null" and a repeated Origin have no canonical form.
		canonical, ok := canonicalOrigin(origin)
		return ok && slices.Contains(c.origins, canonical) && (site == "same-origin" || custom)
	default:
		return site == "same-origin" || (site == "" && custom)
	}
}

func joinedHeader(r *http.Request, name string) string {
	return strings.Join(r.Header.Values(name), ", ")
}
