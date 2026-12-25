package auth_test

import (
	"context"
	"strings"
	"testing"

	"github.com/usepassflow/go/auth"
)

func claimsWithRoles() *auth.Claims {
	return &auth.Claims{Tenants: map[string]auth.TenantMembership{
		"t1": {ID: "t1", Name: "Tenant One", Roles: []string{"admin"},
			Groups: []auth.Group{{ID: "other", Roles: []string{"viewer"}}}},
	}}
}

// R2, R3: the roles of other groups do not count as tenant roles.
func TestClaims_RolesAreTheTenantRoles(t *testing.T) {
	c := claimsWithRoles()
	equal(t, c.Roles("t1"), []string{"admin"})
	equal(t, c.HasRole("t1", "admin"), true)
	equal(t, c.HasRole("t1", "viewer"), false)
}

// R3: a missing or roleless tenant grants no roles.
func TestClaims_RolesOfAMissingTenantAreNil(t *testing.T) {
	c := claimsWithRoles()
	c.Tenants["t2"] = auth.TenantMembership{ID: "t2"}
	equal(t, c.Roles("missing"), []string(nil))
	equal(t, len(c.Roles("t2")), 0)
	equal(t, c.HasRole("missing", "admin"), false)
	equal(t, c.HasRole("t2", "admin"), false)
}

// R3: changing the result does not change the claims.
func TestClaims_RolesReturnsACopy(t *testing.T) {
	c := claimsWithRoles()
	first := c.Roles("t1")
	if len(first) != 1 {
		t.Fatal("expected one role")
	}
	first[0] = "owner"
	equal(t, c.Roles("t1"), []string{"admin"})
	equal(t, c.HasRole("t1", "admin"), true)
	equal(t, c.HasRole("t1", "owner"), false)
	equal(t, c.Roles("missing"), []string(nil))
}

// R1, R5: invalid entry data does not invalidate the token.
func TestClaims_UndecodableMembershipDropsTenantOnly(t *testing.T) {
	runTokenRows(t, func(row tokenCase) bool { return len(row.Expect.TenantsAbsent) > 0 })
	keys := testKeys(t)
	for _, tc := range []struct {
		member string
		value  any
	}{{"roles", "admin"}, {"groups", "x"}, {"name", 1}} {
		t.Run(tc.member, func(t *testing.T) {
			h := newJWKSHarness(t, keys["rsa"])
			v := h.verifier(t, nil)
			payload := happyClaims()
			payload["tenants"] = []any{
				map[string]any{"id": "bad", tc.member: tc.value},
				map[string]any{"id": "good", "roles": []string{"viewer"}},
			}
			c, err := v.Verify(context.Background(), signToken(t, keys["rsa"], payload, nil))
			requireOutcome(t, c, err, "ok", "")
			if _, exists := c.Tenants["bad"]; exists {
				t.Error("bad membership retained")
			}
			equal(t, c.Roles("good"), []string{"viewer"})
		})
	}
}

func TestClaims_MembershipKeysAreExact(t *testing.T) {
	runTokenRows(t, func(row tokenCase) bool { return row.ID == "tenants-keys-match-exactly" })

	// R5: groups are ordered, and an absent group ID does not drop the tenant.
	key := generateTestKey(t, "EC", "groups", 256)
	v := newJWKSHarness(t, key).verifier(t, nil)
	payload := happyClaims()
	payload["tenants"] = []any{map[string]any{
		"id": "t1",
		"groups": []any{
			map[string]any{"id": "z", "name": "First", "roles": []string{"viewer"}},
			map[string]any{"ID": "ignored", "Name": "ignored", "ROLES": []string{"admin"}},
			map[string]any{"id": "a", "name": "Last", "roles": []string{"editor"}},
		},
	}}
	claims, err := v.Verify(context.Background(), signToken(t, key, payload, nil))
	requireOutcome(t, claims, err, "ok", "")
	groups := claims.Tenants["t1"].Groups
	if len(groups) != 3 {
		t.Fatalf("got %d groups, want 3", len(groups))
	}
	equal(t, groups[0], auth.Group{ID: "z", Name: "First", Roles: []string{"viewer"}})
	equal(t, groups[1].ID, "")
	equal(t, groups[1].Name, "")
	equal(t, len(groups[1].Roles), 0)
	equal(t, groups[2], auth.Group{ID: "a", Name: "Last", Roles: []string{"editor"}})
}

func TestClaims_NonStringRoleDropsTenantOnly(t *testing.T) {
	key := generateTestKey(t, "RSA", "k1", 2048)
	for _, where := range []string{"roles", "group roles"} {
		for _, invalid := range []struct {
			name  string
			value any
		}{{"number", 1}, {"null", nil}} {
			t.Run(where+"/"+invalid.name, func(t *testing.T) {
				h := newJWKSHarness(t, key)
				v := h.verifier(t, nil)
				roles := []any{"admin"}
				groupRoles := []any{"viewer"}
				if where == "roles" {
					roles = append(roles, invalid.value)
				} else {
					groupRoles = append(groupRoles, invalid.value)
				}
				payload := happyClaims()
				payload["tenants"] = []any{
					map[string]any{"id": "bad", "roles": roles, "groups": []any{map[string]any{"id": "g", "roles": groupRoles}}},
					map[string]any{"id": "good", "roles": []string{"viewer"}},
				}
				claims, err := v.Verify(context.Background(), signToken(t, key, payload, nil))
				requireOutcome(t, claims, err, "ok", "")
				if _, exists := claims.Tenants["bad"]; exists {
					t.Error("invalid role retained a tenant")
				}
				equal(t, claims.Roles("good"), []string{"viewer"})
			})
		}
	}
	runTokenRows(t, func(row tokenCase) bool {
		return strings.HasPrefix(row.ID, "tenants-") && (strings.Contains(row.ID, "null-in-") || strings.Contains(row.ID, "number-in-"))
	})
}

// R4: only the scope string grants scopes.
func TestClaims_ScopesComeFromTheScopeString(t *testing.T) {
	runTokenRows(t, func(row tokenCase) bool { return strings.HasPrefix(row.ID, "scope-") })

	key := generateTestKey(t, "EC", "scopes", 256)
	v := newJWKSHarness(t, key).verifier(t, nil)
	payload := happyClaims()
	payload["scope"] = " write  read\tother write "
	claims, err := v.Verify(context.Background(), signToken(t, key, payload, nil))
	requireOutcome(t, claims, err, "ok", "")
	equal(t, claims.Scopes, []string{"write", "read\tother", "write"})
}

// R6: a malformed entry still counts toward the duplicate ID.
func TestClaims_DuplicateTenantIDDropsTheTenant(t *testing.T) {
	runTokenRows(t, func(row tokenCase) bool { return row.ID == "tenants-duplicate-id-drops-the-tenant" })
}

func TestClaims_VerifiedByIsObjectIdentity(t *testing.T) {
	key := generateTestKey(t, "RSA", "k1", 2048)
	h := newJWKSHarness(t, key)
	v, w := h.verifier(t, nil), h.verifier(t, nil)
	c, err := v.Verify(context.Background(), signToken(t, key, happyClaims(), nil))
	requireOutcome(t, c, err, "ok", "")
	copied := *c
	equal(t, c.SessionID, "session-1")
	equal(t, c.Issuer, "https://auth.example.com")
	equal(t, c.Type, "access")
	equal(t, c.Audience, []string{"app-1"})
	equal(t, c.AMR, []string{"pwd", "otp"})
	equal(t, c.AuthTime.Unix(), int64(1699999940))
	equal(t, c.IssuedAt.Unix(), int64(1699999940))
	equal(t, c.ExpiresAt.Unix(), int64(1700100000))
	equal(t, c.Raw["sid"], "session-1")
	equal(t, c.VerifiedBy(v), true)
	equal(t, c.VerifiedBy(w), false)
	equal(t, copied.VerifiedBy(v), false)
	equal(t, copied.VerifiedBy(w), false)
	equal(t, (&auth.Claims{}).VerifiedBy(v), false)
	equal(t, c.VerifiedBy(nil), false)
	var nilClaims *auth.Claims
	equal(t, nilClaims.VerifiedBy(v), false)
	ctx := auth.ContextWithClaims(context.Background(), c)
	got, ok := auth.ClaimsFromContext(ctx)
	equal(t, ok, true)
	if got != c {
		t.Error("context did not preserve public claims identity")
	}
	equal(t, got.VerifiedBy(v), true)
}
