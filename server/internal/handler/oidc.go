package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Generic OpenID Connect sign-in reuses the Google sign-in flow end to end
// (web callback, desktop deep link, CLI callback). When OIDC_ISSUER is set,
// the authorization, token and userinfo endpoints come from the issuer's
// discovery document instead of Google's fixed URLs, and the client
// credentials come from OIDC_CLIENT_ID / OIDC_CLIENT_SECRET (falling back to
// the GOOGLE_* variables).

const googleAuthorizeURL = "https://accounts.google.com/o/oauth2/v2/auth"
const googleTokenURL = "https://oauth2.googleapis.com/token"
const googleUserInfoURL = "https://www.googleapis.com/oauth2/v2/userinfo"

type oauthEndpoints struct {
	Authorize string
	Token     string
	UserInfo  string
	// Generic is true for an OIDC issuer; such providers must assert a
	// verified email before an account is matched or created.
	Generic bool
}

type oidcDiscovery struct {
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
}

var oidcDiscoveryCache struct {
	sync.Mutex
	issuer  string
	doc     oidcDiscovery
	fetched time.Time
}

const oidcDiscoveryTTL = time.Hour

func oidcIssuer() string {
	return strings.TrimRight(strings.TrimSpace(os.Getenv("OIDC_ISSUER")), "/")
}

func oauthClientCredentials() (string, string) {
	id := strings.TrimSpace(os.Getenv("OIDC_CLIENT_ID"))
	secret := os.Getenv("OIDC_CLIENT_SECRET")
	if id == "" {
		id = os.Getenv("GOOGLE_CLIENT_ID")
	}
	if secret == "" {
		secret = os.Getenv("GOOGLE_CLIENT_SECRET")
	}
	return id, secret
}

func oauthRedirectURI() string {
	if v := os.Getenv("OIDC_REDIRECT_URI"); v != "" {
		return v
	}
	return os.Getenv("GOOGLE_REDIRECT_URI")
}

// oidcProviderName is the label of the sign-in button; empty means Google.
func oidcProviderName() string {
	if oidcIssuer() == "" {
		return ""
	}
	if v := strings.TrimSpace(os.Getenv("OIDC_PROVIDER_NAME")); v != "" {
		return v
	}
	return "SSO"
}

func resolveOAuthEndpoints(ctx context.Context, client *http.Client) (oauthEndpoints, error) {
	issuer := oidcIssuer()
	if issuer == "" {
		return oauthEndpoints{Authorize: googleAuthorizeURL, Token: googleTokenURL, UserInfo: googleUserInfoURL}, nil
	}
	doc, err := loadOIDCDiscovery(ctx, client, issuer)
	if err != nil {
		return oauthEndpoints{}, err
	}
	return oauthEndpoints{Authorize: doc.AuthorizationEndpoint, Token: doc.TokenEndpoint, UserInfo: doc.UserinfoEndpoint, Generic: true}, nil
}

func loadOIDCDiscovery(ctx context.Context, client *http.Client, issuer string) (oidcDiscovery, error) {
	c := &oidcDiscoveryCache
	c.Lock()
	defer c.Unlock()
	if c.issuer == issuer && time.Since(c.fetched) < oidcDiscoveryTTL {
		return c.doc, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return oidcDiscovery{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return oidcDiscovery{}, fmt.Errorf("oidc discovery: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return oidcDiscovery{}, fmt.Errorf("oidc discovery: status %d", resp.StatusCode)
	}
	var doc oidcDiscovery
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return oidcDiscovery{}, fmt.Errorf("oidc discovery: %w", err)
	}
	if doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" || doc.UserinfoEndpoint == "" {
		return oidcDiscovery{}, fmt.Errorf("oidc discovery: incomplete document")
	}
	c.issuer, c.doc, c.fetched = issuer, doc, time.Now()
	return doc, nil
}

func oauthClientIDForConfig() string {
	id, _ := oauthClientCredentials()
	return id
}
