package auth

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// The claim names Passflow writes at the root of an access token, beyond the registered ones.
const (
	claimACR      = "acr"
	claimAMR      = "amr"
	claimAuthTime = "auth_time"
	claimClientID = "client_id"
	claimScope    = "scope"
	claimSession  = "sid"
	claimTenants  = "tenants"
	claimType     = "type"
)

// maxExactSeconds is the largest numeric date read from a token, 2^53: above it a JSON number is
// no longer an exact count of seconds, and converting it to int64 could overflow.
const maxExactSeconds = float64(1 << 53)

// TenantMembership is one entry of the tenants claim: a tenant the subject belongs to.
type TenantMembership struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Roles are the subject's roles in the tenant's root group. [Claims.Roles] returns a copy.
	Roles []string `json:"roles"`
	// Groups are the subject's other groups in the tenant. The root group is not among them, and a
	// group's roles are not roles in the tenant.
	Groups []Group `json:"groups"`
}

// Group is a group of a tenant the subject is in, other than the root group.
type Group struct {
	ID    string   `json:"id"`
	Name  string   `json:"name"`
	Roles []string `json:"roles"`
}

// Claims is what a verified token says about its subject.
type Claims struct {
	Subject, Issuer, Type, SessionID string
	// ClientID is the client the token was issued to. It is empty when client_id is absent.
	ClientID string
	Audience []string
	AMR      []string
	// Scopes holds the space-separated scope claim. A token without a scope claim, or with one that
	// is not a string, has no scopes.
	Scopes              []string
	ExpiresAt, IssuedAt time.Time
	// AuthTime is the zero time when auth_time is absent or not a number.
	AuthTime time.Time
	// ACR is ACRNone when acr is absent or not a string.
	ACR ACR
	// Tenants holds the tenants claim by tenant ID. It is empty when the claim is absent or not an
	// array. An entry without a non-empty string id, an entry that does not decode (such as one with
	// a non-string in a role array), and every entry of an id that two entries name are dropped
	// without invalidating the token. Passflow writes tenants into an access token only when the
	// app's or resource's access-token claim list names tenants.
	Tenants map[string]TenantMembership
	// VerifiedAt is the verifier's clock at verification, at full precision. Freshness is measured
	// from it in whole seconds.
	VerifiedAt time.Time
	// Raw is every claim as decoded from JSON.
	Raw map[string]any

	// verifiedBy and self are the provenance: the verifier whose Verify returned this exact
	// object. A struct copy carries both fields, but its self still points at the original, so a
	// copy fails VerifiedBy and is verified again. Both are nil on hand-built claims.
	verifiedBy *Verifier
	self       *Claims
}

// Roles returns the subject's roles in a tenant: the roles of its root group, as the tenants claim
// carries them. A missing tenant has none. The caller owns the result: writing to it does not change
// the claims.
func (c *Claims) Roles(tenantID string) []string {
	if c == nil {
		return nil
	}
	return slices.Clone(c.Tenants[tenantID].Roles)
}

// HasRole reports whether the subject holds a role in a tenant, as resolved by [Claims.Roles].
func (c *Claims) HasRole(tenantID, role string) bool {
	return slices.Contains(c.Roles(tenantID), role)
}

// HasScopes reports whether the token carries every one of the scopes. A scope is what the user
// delegated to the client, not what the user may do.
func (c *Claims) HasScopes(scopes ...string) bool {
	if c == nil {
		return false
	}
	for _, scope := range scopes {
		if !slices.Contains(c.Scopes, scope) {
			return false
		}
	}
	return true
}

// VerifiedBy reports whether these are the exact claims v's Verify returned. It is false for a
// struct copy, for hand-built claims and for claims from any other verifier, even one configured
// identically.
func (c *Claims) VerifiedBy(v *Verifier) bool {
	return c != nil && v != nil && c.self == c && c.verifiedBy == v
}

type claimsContextKey struct{}

// ContextWithClaims returns a context carrying the claims. It does not change their provenance.
func ContextWithClaims(ctx context.Context, c *Claims) context.Context {
	return context.WithValue(ctx, claimsContextKey{}, c)
}

// ClaimsFromContext returns the claims in a context.
func ClaimsFromContext(ctx context.Context) (*Claims, bool) {
	c, ok := ctx.Value(claimsContextKey{}).(*Claims)
	return c, ok && c != nil
}

// newClaims extracts claims fail closed: a claim of the wrong JSON type reads as absent.
func newClaims(raw jwt.MapClaims) *Claims {
	c := &Claims{
		Subject:   stringClaim(raw, "sub"),
		Issuer:    stringClaim(raw, "iss"),
		Type:      stringClaim(raw, claimType),
		SessionID: stringClaim(raw, claimSession),
		ClientID:  stringClaim(raw, claimClientID),
		AMR:       stringsClaim(raw[claimAMR]),
		Scopes:    scopesClaim(raw[claimScope]),
		ExpiresAt: numericDate(raw["exp"]),
		IssuedAt:  numericDate(raw["iat"]),
		AuthTime:  numericDate(raw[claimAuthTime]),
		ACR:       ACRNone,
		Tenants:   tenantsClaim(raw[claimTenants]),
		Raw:       raw,
	}
	if audience, err := raw.GetAudience(); err == nil {
		c.Audience = audience
	}
	if acr, ok := raw[claimACR].(string); ok {
		c.ACR = ACR(acr)
	}
	return c
}

func stringClaim(raw jwt.MapClaims, name string) string {
	s, _ := raw[name].(string)
	return s
}

// scopesClaim splits the scope claim on spaces. A token without one, or with one that is not a
// string, has no scopes.
func scopesClaim(v any) []string {
	s, _ := v.(string)
	return strings.FieldsFunc(s, func(r rune) bool { return r == ' ' })
}

// stringsClaim reads a JSON array of strings, keeping only the strings.
func stringsClaim(v any) []string {
	items, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// numericDate reads a JSON number of seconds since the epoch, truncated toward zero. Anything else
// is the zero time.
func numericDate(v any) time.Time {
	seconds, ok := v.(float64)
	if !ok || seconds > maxExactSeconds || seconds < -maxExactSeconds {
		return time.Time{}
	}
	return time.Unix(int64(seconds), 0)
}

// tenantsClaim reads the tenants claim. Anything but an array is no tenants. An entry is kept by
// its id, which must be a non-empty string; an id that two or more entries name drops all of them,
// whether or not they decode, and so does an entry that does not decode.
func tenantsClaim(v any) map[string]TenantMembership {
	tenants := map[string]TenantMembership{}
	entries, ok := v.([]any)
	if !ok {
		return tenants
	}
	named := make(map[string]int, len(entries))
	for _, entry := range entries {
		named[tenantID(entry)]++
	}
	for _, entry := range entries {
		id := tenantID(entry)
		if id == "" || named[id] > 1 {
			continue
		}
		if membership, ok := decodeMembership(entry); ok {
			tenants[id] = membership
		}
	}
	return tenants
}

// tenantID is an entry's id when the entry is an object whose id is a string, else "".
func tenantID(entry any) string {
	fields, _ := entry.(map[string]any)
	id, _ := fields["id"].(string)
	return id
}

// decodeMembership reads one entry of the tenants claim by exact key: encoding/json would match a
// struct's fields case-insensitively, and read a null array member as an empty string. An absent or
// null member is unset, and a null entry in groups is left out. Any other wrong type, including a
// non-string in a role array, makes the entry undecodable. @passflow/node applies the same rules.
func decodeMembership(entry any) (TenantMembership, bool) {
	fields, ok := entry.(map[string]any)
	if !ok {
		return TenantMembership{}, false
	}
	var m TenantMembership
	if m.ID, ok = optionalString(fields["id"]); !ok {
		return TenantMembership{}, false
	}
	if m.Name, ok = optionalString(fields["name"]); !ok {
		return TenantMembership{}, false
	}
	if m.Roles, ok = optionalStrings(fields["roles"]); !ok {
		return TenantMembership{}, false
	}
	if m.Groups, ok = optionalGroups(fields["groups"]); !ok {
		return TenantMembership{}, false
	}
	return m, true
}

func optionalString(v any) (string, bool) {
	if v == nil {
		return "", true
	}
	s, ok := v.(string)
	return s, ok
}

func optionalStrings(v any) ([]string, bool) {
	if v == nil {
		return nil, true
	}
	items, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// optionalGroups reads a JSON array of groups, leaving out an entry that is null. A group's members
// follow the entry's rules: an absent or null id, name or roles is unset, so such a group is kept
// with ID "".
func optionalGroups(v any) ([]Group, bool) {
	if v == nil {
		return nil, true
	}
	items, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]Group, 0, len(items))
	for _, item := range items {
		if item == nil {
			continue
		}
		fields, ok := item.(map[string]any)
		if !ok {
			return nil, false
		}
		var g Group
		if g.ID, ok = optionalString(fields["id"]); !ok {
			return nil, false
		}
		if g.Name, ok = optionalString(fields["name"]); !ok {
			return nil, false
		}
		if g.Roles, ok = optionalStrings(fields["roles"]); !ok {
			return nil, false
		}
		out = append(out, g)
	}
	return out, true
}
