package handler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/multica-ai/multica/server/internal/auth"
)

func fakeIDToken(t *testing.T, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc(payload) + "."
}

func TestOIDCStaffConfig(t *testing.T) {
	cases := []struct {
		name, issuer, claim, values string
		want                        bool
	}{
		{"all set", "https://sso.example/realms/x", "realm_access.roles", "staff", true},
		{"no values", "https://sso.example/realms/x", "realm_access.roles", " , ", false},
		{"no claim", "https://sso.example/realms/x", "", "staff", false},
		{"no issuer", "", "groups", "staff", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("OIDC_ISSUER", tc.issuer)
			t.Setenv("OIDC_STAFF_CLAIM", tc.claim)
			t.Setenv("OIDC_STAFF_VALUES", tc.values)
			if got := OIDCStaffConfigured(); got != tc.want {
				t.Fatalf("OIDCStaffConfigured() = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestIsOIDCStaff(t *testing.T) {
	t.Setenv("OIDC_ISSUER", "https://sso.example/realms/x")
	t.Setenv("OIDC_STAFF_CLAIM", "realm_access.roles, groups")
	t.Setenv("OIDC_STAFF_VALUES", "bitblade-staff,/bitblade-staff")

	roles := func(r ...any) map[string]any {
		return map[string]any{"realm_access": map[string]any{"roles": r}}
	}
	cases := []struct {
		name     string
		id, info map[string]any
		want     bool
	}{
		{"realm role in id token", roles("offline_access", "bitblade-staff"), nil, true},
		{"group in id token", map[string]any{"groups": []any{"/bitblade-staff"}}, nil, true},
		{"other role", roles("offline_access"), nil, false},
		{"group is not the role name", map[string]any{"groups": []any{"bitblade-staff-extra"}}, nil, false},
		{"claim only in userinfo", map[string]any{"sub": "1"}, roles("bitblade-staff"), true},
		{"id token claim present wins over userinfo", roles("offline_access"), roles("bitblade-staff"), false},
		{"no claims", nil, nil, false},
		{"claim of wrong type", map[string]any{"groups": 7}, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isOIDCStaff(tc.id, tc.info); got != tc.want {
				t.Fatalf("isOIDCStaff = %t, want %t", got, tc.want)
			}
		})
	}

	t.Run("off without variables", func(t *testing.T) {
		t.Setenv("OIDC_STAFF_VALUES", "")
		if isOIDCStaff(roles("bitblade-staff"), nil) {
			t.Fatal("staff admission must be off without OIDC_STAFF_VALUES")
		}
	})
}

func TestClaimStringsFlatKeyWithDots(t *testing.T) {
	got, ok := claimStrings(map[string]any{"https://x.example/roles": []any{"a", "b"}}, "https://x.example/roles")
	if !ok || len(got) != 2 || got[1] != "b" {
		t.Fatalf("got %v, %t", got, ok)
	}
}

func TestIDTokenClaimsRejectsMalformed(t *testing.T) {
	for _, tok := range []string{"", "abc", "a.b", "a.!!!.c", "a." + base64.RawURLEncoding.EncodeToString([]byte("[1]")) + ".c"} {
		if idTokenClaims(tok) != nil {
			t.Errorf("idTokenClaims(%q) must be nil", tok)
		}
	}
}

// staffProvider is a fake issuer whose ID token and userinfo carry the given roles.
func staffProvider(t *testing.T, email string, roles []string) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/realms/test/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"authorization_endpoint": srv.URL + "/realms/test/auth",
				"token_endpoint":         srv.URL + "/realms/test/token",
				"userinfo_endpoint":      srv.URL + "/realms/test/userinfo",
			})
		case "/realms/test/token":
			idToken := fakeIDToken(t, map[string]any{
				"email":        email,
				"realm_access": map[string]any{"roles": roles},
			})
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "at", "token_type": "Bearer", "id_token": idToken})
		case "/realms/test/userinfo":
			_, _ = io.WriteString(w, `{"email":"`+email+`","name":"S","email_verified":true}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestOIDCStaffLogin needs the test database. It drives the real sign-in
// handler and the real access allowlist with the staff lookup wired the way
// cmd/server wires it.
func TestOIDCStaffLogin(t *testing.T) {
	if testHandler == nil || testPool == nil {
		t.Skip("database not available")
	}
	const email = "staff-login@outsider.example"
	dbfx.Cleanup(t, `DELETE FROM user_oidc_staff WHERE user_id IN (SELECT id FROM "user" WHERE email = $1)`, email)
	dbfx.Cleanup(t, `DELETE FROM "user" WHERE email = $1`, email)
	t.Cleanup(func() { auth.SetAccessAllowlist(nil) })

	newGate := func() {
		a, err := auth.ParseAccessAllowlist("*@allowed.example", nil)
		if err != nil {
			t.Fatal(err)
		}
		a.SetStaffLookup(func(ctx context.Context, userID string) (bool, error) {
			var ok bool
			err := testPool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM user_oidc_staff WHERE user_id = $1::uuid)`, userID).Scan(&ok)
			return ok, err
		})
		auth.SetAccessAllowlist(a)
	}

	login := func(roles []string) (int, LoginResponse) {
		srv := staffProvider(t, email, roles)
		useOIDC(t, srv)
		t.Setenv("OIDC_STAFF_CLAIM", "realm_access.roles")
		t.Setenv("OIDC_STAFF_VALUES", "bitblade-staff")
		h := *testHandler
		h.cfg = Config{AllowSignup: false} // signup closed: staff must still get in
		h.googleOAuthHTTPClient = srv.Client()
		req := httptest.NewRequest(http.MethodPost, "/auth/google", strings.NewReader(`{"code":"c1","redirect_uri":"https://x/auth/callback"}`))
		rec := httptest.NewRecorder()
		h.GoogleLogin(rec, req)
		var got LoginResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &got)
		return rec.Code, got
	}
	staffRows := func() int {
		return dbfx.Count(t, `SELECT count(*) FROM user_oidc_staff WHERE user_id IN (SELECT id FROM "user" WHERE email = $1)`, email)
	}

	t.Run("non-staff is rejected and not created", func(t *testing.T) {
		newGate()
		if code, _ := login([]string{"offline_access"}); code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", code)
		}
		if n := dbfx.Count(t, `SELECT count(*) FROM "user" WHERE email = $1`, email); n != 0 {
			t.Fatal("a rejected sign-in must not create an account")
		}
	})

	var userID string
	t.Run("staff is admitted and stays admitted on later requests", func(t *testing.T) {
		newGate()
		code, got := login([]string{"offline_access", "bitblade-staff"})
		if code != http.StatusOK || got.Token == "" {
			t.Fatalf("status = %d, want 200", code)
		}
		userID = got.User.ID
		if staffRows() != 1 {
			t.Fatal("staff status must be stored")
		}
		// The checks the auth middleware, hub and background paths run per request.
		if err := auth.CheckUserAccess(context.Background(), userID, email); err != nil {
			t.Fatalf("session credential with email: %v", err)
		}
		if err := auth.CheckUserAccess(context.Background(), userID, ""); err != nil {
			t.Fatalf("credential carrying only the user id: %v", err)
		}
		// No automatic workspace membership.
		if n := dbfx.Count(t, `SELECT count(*) FROM member WHERE user_id = $1::uuid`, userID); n != 0 {
			t.Fatalf("staff sign-in must not add workspace memberships, got %d", n)
		}
	})

	t.Run("role removed: next sign-in is rejected and status cleared", func(t *testing.T) {
		newGate() // fresh process view, as after the staff cache TTL
		if code, _ := login([]string{"offline_access"}); code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", code)
		}
		if staffRows() != 0 {
			t.Fatal("staff status must be cleared")
		}
		if err := auth.CheckUserAccess(context.Background(), userID, email); err == nil {
			t.Fatal("a user without staff status must be refused again")
		}
	})

	t.Run("without the variables nothing changes", func(t *testing.T) {
		newGate()
		srv := staffProvider(t, email, []string{"bitblade-staff"})
		useOIDC(t, srv)
		t.Setenv("OIDC_STAFF_CLAIM", "")
		t.Setenv("OIDC_STAFF_VALUES", "")
		h := *testHandler
		h.cfg = Config{AllowSignup: true}
		h.googleOAuthHTTPClient = srv.Client()
		req := httptest.NewRequest(http.MethodPost, "/auth/google", strings.NewReader(`{"code":"c1","redirect_uri":"https://x/auth/callback"}`))
		rec := httptest.NewRecorder()
		h.GoogleLogin(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
		if staffRows() != 0 {
			t.Fatal("no staff status may be written without the variables")
		}
	})
}
