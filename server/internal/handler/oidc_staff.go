package handler

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
)

// Staff admission for OIDC sign-in. OIDC_STAFF_CLAIM names one or more claim
// paths (comma separated, dotted for nested objects, e.g.
// "realm_access.roles,groups") and OIDC_STAFF_VALUES the values that mark an
// employee (e.g. "bitblade-staff,/bitblade-staff"). A user whose claim holds
// one of the values is admitted by the OIDC sign-in regardless of
// ACCESS_ALLOWED_EMAILS, ALLOWED_EMAILS, ALLOWED_EMAIL_DOMAINS and
// ALLOW_SIGNUP. Both variables are required; with either missing the feature
// is off and nothing changes. It never applies to Google or email-code sign-in.

func splitList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func oidcStaffConfig() (claims, values []string) {
	if oidcIssuer() == "" {
		return nil, nil
	}
	claims = splitList(os.Getenv("OIDC_STAFF_CLAIM"))
	values = splitList(os.Getenv("OIDC_STAFF_VALUES"))
	if len(claims) == 0 || len(values) == 0 {
		return nil, nil
	}
	return claims, values
}

// OIDCStaffConfigured reports whether staff admission is switched on.
func OIDCStaffConfigured() bool {
	claims, _ := oidcStaffConfig()
	return len(claims) > 0
}

// idTokenClaims decodes the payload of an ID token without verifying its
// signature. That is acceptable only because the token was received straight
// from the issuer's token endpoint over TLS in the same code exchange (OIDC
// Core 3.1.3.7); it must never be used on a token from any other source.
func idTokenClaims(idToken string) map[string]any {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil
	}
	return claims
}

// claimStrings resolves a claim path in claims. A flat key equal to the whole
// path wins (claims such as "https://x/roles" contain dots); otherwise the
// path is walked through nested objects. A string claim yields one value, an
// array its string elements. ok is false when the claim is absent.
func claimStrings(claims map[string]any, path string) (vals []string, ok bool) {
	if claims == nil {
		return nil, false
	}
	var cur any
	if v, found := claims[path]; found {
		cur = v
	} else {
		cur = claims
		for _, seg := range strings.Split(path, ".") {
			m, isMap := cur.(map[string]any)
			if !isMap {
				return nil, false
			}
			next, found := m[seg]
			if !found {
				return nil, false
			}
			cur = next
		}
	}
	switch v := cur.(type) {
	case string:
		return []string{v}, true
	case []any:
		for _, item := range v {
			if s, isStr := item.(string); isStr {
				vals = append(vals, s)
			}
		}
		return vals, true
	}
	return nil, true
}

// isOIDCStaff reports whether the sign-in carries a staff value. For each
// configured claim the ID token is used, and the userinfo response only when
// the ID token does not contain that claim.
func isOIDCStaff(idClaims, userinfo map[string]any) bool {
	claims, values := oidcStaffConfig()
	for _, path := range claims {
		got, ok := claimStrings(idClaims, path)
		if !ok {
			got, _ = claimStrings(userinfo, path)
		}
		for _, g := range got {
			for _, want := range values {
				if g == want {
					return true
				}
			}
		}
	}
	return false
}
