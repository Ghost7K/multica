package handler

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeOIDCProvider serves discovery, token and userinfo for one issuer.
func fakeOIDCProvider(t *testing.T, emailVerified string) *httptest.Server {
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
			_ = r.ParseForm()
			if r.PostForm.Get("client_id") != "oidc-client" || r.PostForm.Get("code") != "c1" {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, `{"access_token":"at","token_type":"Bearer"}`)
		case "/realms/test/userinfo":
			if r.Header.Get("Authorization") != "Bearer at" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `{"email":"a@example.com","name":"A"`+emailVerified+`}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func useOIDC(t *testing.T, srv *httptest.Server) {
	t.Helper()
	t.Setenv("OIDC_ISSUER", srv.URL+"/realms/test/")
	t.Setenv("OIDC_CLIENT_ID", "oidc-client")
	t.Setenv("OIDC_CLIENT_SECRET", "s")
	t.Setenv("OIDC_PROVIDER_NAME", "Bitblade")
	oidcDiscoveryCache.Lock()
	oidcDiscoveryCache.fetched = time.Time{}
	oidcDiscoveryCache.Unlock()
}

func TestResolveOAuthEndpointsUsesDiscovery(t *testing.T) {
	srv := fakeOIDCProvider(t, "")
	useOIDC(t, srv)
	ep, err := resolveOAuthEndpoints(t.Context(), srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if !ep.Generic || ep.Token != srv.URL+"/realms/test/token" || ep.Authorize != srv.URL+"/realms/test/auth" {
		t.Fatalf("endpoints = %+v", ep)
	}
}

func TestResolveOAuthEndpointsDefaultsToGoogle(t *testing.T) {
	t.Setenv("OIDC_ISSUER", "")
	ep, err := resolveOAuthEndpoints(t.Context(), http.DefaultClient)
	if err != nil || ep.Generic || ep.Token != googleTokenURL {
		t.Fatalf("endpoints = %+v, err = %v", ep, err)
	}
}

func TestOIDCLoginRejectsUnverifiedEmail(t *testing.T) {
	for name, verified := range map[string]string{"missing": "", "false": `,"email_verified":false`} {
		t.Run(name, func(t *testing.T) {
			srv := fakeOIDCProvider(t, verified)
			useOIDC(t, srv)
			h := newTestHandler(Config{})
			h.googleOAuthHTTPClient = srv.Client()
			req := httptest.NewRequest(http.MethodPost, "/auth/google", strings.NewReader(`{"code":"c1","redirect_uri":"https://x/auth/callback"}`))
			rec := httptest.NewRecorder()
			h.GoogleLogin(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
			}
		})
	}
}

func TestConfigExposesOIDCAuthorizeURL(t *testing.T) {
	srv := fakeOIDCProvider(t, "")
	useOIDC(t, srv)
	orig := googleOAuthClient
	googleOAuthClient = srv.Client()
	t.Cleanup(func() { googleOAuthClient = orig })
	h := newTestHandler(Config{})
	rec := httptest.NewRecorder()
	h.GetConfig(rec, httptest.NewRequest(http.MethodGet, "/api/config", nil))
	var got AppConfig
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.GoogleClientID != "oidc-client" || got.OIDCAuthorizeURL != srv.URL+"/realms/test/auth" || got.OIDCProviderName != "Bitblade" {
		t.Fatalf("config = %+v", got)
	}
}
