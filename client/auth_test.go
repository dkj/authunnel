package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseClientConfigHelpFlag(t *testing.T) {
	for _, arg := range []string{"-h", "--help"} {
		_, err := parseClientConfig([]string{arg}, func(string) string { return "" })
		if !errors.Is(err, flag.ErrHelp) {
			t.Errorf("parseClientConfig(%q) error = %v, want flag.ErrHelp", arg, err)
		}
	}
}

func TestParseClientConfigHelpPositional(t *testing.T) {
	_, err := parseClientConfig([]string{"help"}, func(string) string { return "" })
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("parseClientConfig(\"help\") error = %v, want flag.ErrHelp", err)
	}
}

func TestParseClientConfigVersionFlag(t *testing.T) {
	for _, arg := range []string{"--version", "version"} {
		_, err := parseClientConfig([]string{arg}, func(string) string { return "" })
		if !errors.Is(err, flag.ErrHelp) {
			t.Errorf("parseClientConfig(%q) error = %v, want flag.ErrHelp", arg, err)
		}
	}
}

func TestParseClientConfigAccessTokenFromEnv(t *testing.T) {
	cfg, err := parseClientConfig(
		[]string{"--tunnel-url", "https://tunnel.example/protected/tunnel"},
		envOnly("ACCESS_TOKEN", "tok123"),
	)
	if err != nil {
		t.Fatalf("parseClientConfig failed: %v", err)
	}
	if cfg.AccessToken != "tok123" {
		t.Fatalf("unexpected AccessToken: got %q want %q", cfg.AccessToken, "tok123")
	}
	if cfg.AuthMode != authModeManual {
		t.Fatalf("unexpected AuthMode: got %q want %q", cfg.AuthMode, authModeManual)
	}
}

func TestParseClientConfigAcceptsTunnelURLFlag(t *testing.T) {
	cfg, err := parseClientConfig(
		[]string{"--tunnel-url", "https://example.com/protected/tunnel"},
		envOnly("ACCESS_TOKEN", "tok123"),
	)
	if err != nil {
		t.Fatalf("parseClientConfig failed: %v", err)
	}
	if cfg.TunnelURL != "https://example.com/protected/tunnel" {
		t.Fatalf("unexpected TunnelURL: got %q", cfg.TunnelURL)
	}
}

// envOnly returns a getenv that resolves a single key. Used by parser tests
// that exercise ACCESS_TOKEN-via-environment paths now that --access-token
// has been removed.
func envOnly(key, value string) func(string) string {
	return func(k string) string {
		if k == key {
			return value
		}
		return ""
	}
}

func TestParseClientConfigRejectsMixedManualAndOIDCAuth(t *testing.T) {
	_, err := parseClientConfig([]string{"--oidc-issuer", "http://issuer", "--oidc-client-id", "client"}, func(key string) string {
		if key == "ACCESS_TOKEN" {
			return "token"
		}
		return ""
	})
	if err == nil {
		t.Fatalf("expected mutual exclusivity validation error")
	}
}

func TestParseClientConfigAcceptsOIDCAudienceAndRedirectPort(t *testing.T) {
	cfg, err := parseClientConfig([]string{
		"--oidc-issuer", "https://issuer.example",
		"--oidc-client-id", "client",
		"--oidc-audience", "authunnel-server",
		"--oidc-redirect-port", "38081",
		"--tunnel-url", "https://tunnel.example/protected/tunnel",
	}, func(string) string { return "" })
	if err != nil {
		t.Fatalf("parseClientConfig failed: %v", err)
	}
	if cfg.OIDCAudience != "authunnel-server" {
		t.Fatalf("unexpected OIDC audience: got %q", cfg.OIDCAudience)
	}
	if cfg.OIDCRedirectPort != 38081 {
		t.Fatalf("unexpected OIDC redirect port: got %d", cfg.OIDCRedirectPort)
	}
}

func TestParseClientConfigRejectsInvalidOIDCRedirectPort(t *testing.T) {
	_, err := parseClientConfig([]string{
		"--oidc-issuer", "http://issuer",
		"--oidc-client-id", "client",
		"--oidc-redirect-port", "70000",
	}, func(string) string { return "" })
	if err == nil || !strings.Contains(err.Error(), "between 0 and 65535") {
		t.Fatalf("expected redirect-port validation error, got %v", err)
	}
}

func TestParseClientConfigAcceptsAbsoluteOIDCResource(t *testing.T) {
	for _, resource := range []string{
		"https://authunnel.example/api",
		"https://api.example/path?query=1",
		"myapp://resource",
	} {
		cfg, err := parseClientConfig([]string{
			"--oidc-issuer", "https://issuer.example",
			"--oidc-client-id", "client",
			"--oidc-resource", resource,
			"--tunnel-url", "https://tunnel.example/protected/tunnel",
		}, func(string) string { return "" })
		if err != nil {
			t.Fatalf("parseClientConfig(%q) failed: %v", resource, err)
		}
		if cfg.OIDCResource != resource {
			t.Fatalf("unexpected OIDC resource: got %q want %q", cfg.OIDCResource, resource)
		}
	}
}

func TestParseClientConfigRejectsInvalidOIDCResource(t *testing.T) {
	cases := []struct {
		resource string
		wantMsg  string
	}{
		{"not-a-url", "absolute URI"},
		{"/relative/path", "absolute URI"},
		{"https://api.example/#fragment", "fragment"},
		{"https://api.example/path#", "fragment"},
	}
	for _, tc := range cases {
		_, err := parseClientConfig([]string{
			"--oidc-issuer", "https://issuer.example",
			"--oidc-client-id", "client",
			"--oidc-resource", tc.resource,
			"--tunnel-url", "https://tunnel.example/protected/tunnel",
		}, func(string) string { return "" })
		if err == nil || !strings.Contains(err.Error(), tc.wantMsg) {
			t.Fatalf("--oidc-resource %q: expected error containing %q, got %v", tc.resource, tc.wantMsg, err)
		}
	}
}

func TestParseClientConfigRejectsManualAuthWithManagedOIDCFlags(t *testing.T) {
	_, err := parseClientConfig([]string{"--oidc-audience", "authunnel-server"}, func(key string) string {
		if key == "ACCESS_TOKEN" {
			return "token"
		}
		return ""
	})
	if err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Fatalf("expected manual/OIDC validation error, got %v", err)
	}
}

func TestParseClientConfigRejectsAccessTokenWithOIDCCacheOrNoBrowser(t *testing.T) {
	for _, args := range [][]string{
		{"--oidc-cache", "/tmp/tokens.json"},
		{"--oidc-no-browser"},
		{"--oidc-scopes", "openid"},
	} {
		_, err := parseClientConfig(args, envOnly("ACCESS_TOKEN", "tok"))
		if err == nil || !strings.Contains(err.Error(), "cannot be combined") {
			t.Errorf("parseClientConfig(%v) expected conflict error, got %v", args, err)
		}
	}
}

func TestParseClientConfigRequiresTunnelURL(t *testing.T) {
	_, err := parseClientConfig([]string{
		"--oidc-issuer", "https://issuer.example",
		"--oidc-client-id", "client",
	}, func(string) string { return "" })
	if err == nil || !strings.Contains(err.Error(), "AUTHUNNEL_TUNNEL_URL") {
		t.Fatalf("expected tunnel URL required error, got: %v", err)
	}
}

func TestParseClientConfigAcceptsTunnelURLFromEnv(t *testing.T) {
	cfg, err := parseClientConfig([]string{
		"--oidc-issuer", "https://issuer.example",
		"--oidc-client-id", "client",
	}, func(key string) string {
		if key == "AUTHUNNEL_TUNNEL_URL" {
			return "https://tunnel.example/protected/tunnel"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("parseClientConfig failed: %v", err)
	}
	if cfg.TunnelURL != "https://tunnel.example/protected/tunnel" {
		t.Fatalf("unexpected TunnelURL from env: got %q", cfg.TunnelURL)
	}
}

func TestParseClientConfigFlagOverridesTunnelURLEnv(t *testing.T) {
	cfg, err := parseClientConfig([]string{
		"--oidc-issuer", "https://issuer.example",
		"--oidc-client-id", "client",
		"--tunnel-url", "https://flag.example/protected/tunnel",
	}, func(key string) string {
		if key == "AUTHUNNEL_TUNNEL_URL" {
			return "https://env.example/protected/tunnel"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("parseClientConfig failed: %v", err)
	}
	if cfg.TunnelURL != "https://flag.example/protected/tunnel" {
		t.Fatalf("flag should override env: got %q", cfg.TunnelURL)
	}
}

func TestParseClientConfigRejectsHTTPTunnelURL(t *testing.T) {
	_, err := parseClientConfig([]string{
		"--tunnel-url", "http://tunnel.example/protected/tunnel",
		"--oidc-issuer", "https://issuer.example",
		"--oidc-client-id", "client",
	}, func(string) string { return "" })
	if err == nil || !strings.Contains(err.Error(), "secure scheme") {
		t.Fatalf("expected secure-scheme tunnel-url rejection, got: %v", err)
	}
}

func TestParseClientConfigAcceptsHTTPTunnelURLWithInsecureFlag(t *testing.T) {
	cfg, err := parseClientConfig([]string{
		"--tunnel-url", "http://tunnel.example/protected/tunnel",
		"--oidc-issuer", "https://issuer.example",
		"--oidc-client-id", "client",
		"--insecure-tunnel-url",
	}, func(string) string { return "" })
	if err != nil {
		t.Fatalf("insecure-tunnel-url flag should allow http tunnel URL: %v", err)
	}
	if !cfg.InsecureTunnelURL {
		t.Fatal("InsecureTunnelURL should be true")
	}
}

func TestParseClientConfigAcceptsWSSTunnelURL(t *testing.T) {
	cfg, err := parseClientConfig([]string{
		"--tunnel-url", "wss://tunnel.example/protected/tunnel",
		"--oidc-issuer", "https://issuer.example",
		"--oidc-client-id", "client",
	}, func(string) string { return "" })
	if err != nil {
		t.Fatalf("wss tunnel URL should be accepted: %v", err)
	}
	if cfg.TunnelURL != "wss://tunnel.example/protected/tunnel" {
		t.Fatalf("unexpected TunnelURL: got %q", cfg.TunnelURL)
	}
}

func TestParseClientConfigRejectsWSTunnelURLWithoutInsecureFlag(t *testing.T) {
	_, err := parseClientConfig([]string{
		"--tunnel-url", "ws://tunnel.example/protected/tunnel",
		"--oidc-issuer", "https://issuer.example",
		"--oidc-client-id", "client",
	}, func(string) string { return "" })
	if err == nil || !strings.Contains(err.Error(), "secure scheme") {
		t.Fatalf("expected secure-scheme tunnel-url rejection, got: %v", err)
	}
}

func TestParseClientConfigAcceptsWSTunnelURLWithInsecureFlag(t *testing.T) {
	cfg, err := parseClientConfig([]string{
		"--tunnel-url", "ws://tunnel.example/protected/tunnel",
		"--oidc-issuer", "https://issuer.example",
		"--oidc-client-id", "client",
		"--insecure-tunnel-url",
	}, func(string) string { return "" })
	if err != nil {
		t.Fatalf("insecure-tunnel-url flag should allow ws tunnel URL: %v", err)
	}
	if cfg.TunnelURL != "ws://tunnel.example/protected/tunnel" {
		t.Fatalf("unexpected TunnelURL: got %q", cfg.TunnelURL)
	}
}

func TestParseClientConfigRejectsHTTPOIDCIssuer(t *testing.T) {
	_, err := parseClientConfig([]string{
		"--oidc-issuer", "http://issuer.example",
		"--oidc-client-id", "client",
		"--tunnel-url", "https://tunnel.example/protected/tunnel",
	}, func(string) string { return "" })
	if err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("expected https oidc-issuer rejection, got: %v", err)
	}
}

func TestParseClientConfigAcceptsHTTPOIDCIssuerWithInsecureFlag(t *testing.T) {
	cfg, err := parseClientConfig([]string{
		"--oidc-issuer", "http://issuer.example",
		"--oidc-client-id", "client",
		"--insecure-oidc-issuer",
		"--tunnel-url", "https://tunnel.example/protected/tunnel",
	}, func(string) string { return "" })
	if err != nil {
		t.Fatalf("insecure-oidc-issuer flag should allow http issuer: %v", err)
	}
	if !cfg.InsecureOIDCIssuer {
		t.Fatal("InsecureOIDCIssuer should be true")
	}
}

func TestParseClientConfigAcceptsHTTPSIssuerAndTunnelURL(t *testing.T) {
	cfg, err := parseClientConfig([]string{
		"--oidc-issuer", "https://issuer.example",
		"--oidc-client-id", "client",
		"--tunnel-url", "https://tunnel.example/protected/tunnel",
	}, func(string) string { return "" })
	if err != nil {
		t.Fatalf("valid https:// URLs should be accepted: %v", err)
	}
	if cfg.InsecureTunnelURL || cfg.InsecureOIDCIssuer {
		t.Fatal("insecure flags should default to false")
	}
}

func TestManagedOIDCTokenSourceUsesCachedValidTokenWithoutBrowser(t *testing.T) {
	provider := newFakeOIDCProvider(t)
	cachePath := filepathForTest(t, "tokens.json")
	cache := tokenCache{
		Issuer:      provider.issuer(),
		ClientID:    "authunnel-cli",
		Scopes:      normalizeScopes("openid offline_access"),
		AccessToken: "cached-access-token",
		TokenType:   "Bearer",
		Expiry:      time.Now().Add(5 * time.Minute),
	}
	writeTokenCacheForTest(t, cachePath, cache)

	var browserCalls int
	source := &managedOIDCTokenSource{
		issuer:      provider.issuer(),
		clientID:    "authunnel-cli",
		scopes:      normalizeScopes("openid offline_access"),
		cachePath:   cachePath,
		httpClient:  provider.server.Client(),
		output:      io.Discard,
		openBrowser: func(context.Context, string) error { browserCalls++; return nil },
		now:         time.Now,
	}

	token, err := source.AccessToken(context.Background(), true)
	if err != nil {
		t.Fatalf("expected cached token lookup to succeed, got error: %v", err)
	}
	if token != "cached-access-token" {
		t.Fatalf("unexpected token: got %q", token)
	}
	if browserCalls != 0 {
		t.Fatalf("expected browser not to be opened, got %d calls", browserCalls)
	}
	if provider.tokenRequests() != 0 {
		t.Fatalf("expected token endpoint to remain unused, got %d requests", provider.tokenRequests())
	}
}

func TestManagedOIDCTokenSourceRefreshesExpiredTokenBeforeBrowser(t *testing.T) {
	provider := newFakeOIDCProvider(t)
	provider.rotateRefreshTokens = true
	cachePath := filepathForTest(t, "tokens.json")
	cache := tokenCache{
		Issuer:       provider.issuer(),
		ClientID:     "authunnel-cli",
		Scopes:       normalizeScopes("openid offline_access"),
		AccessToken:  "expired-token",
		RefreshToken: provider.validRefreshToken,
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(-time.Minute),
	}
	writeTokenCacheForTest(t, cachePath, cache)

	var browserCalls int
	source := &managedOIDCTokenSource{
		issuer:      provider.issuer(),
		clientID:    "authunnel-cli",
		scopes:      normalizeScopes("openid offline_access"),
		cachePath:   cachePath,
		httpClient:  provider.server.Client(),
		output:      io.Discard,
		openBrowser: func(context.Context, string) error { browserCalls++; return nil },
		now:         time.Now,
	}

	token, err := source.AccessToken(context.Background(), true)
	if err != nil {
		t.Fatalf("expected refresh flow to succeed, got error: %v", err)
	}
	if got := readTokenCacheForTest(t, cachePath).RefreshToken; got != "refresh-token-2" {
		t.Fatalf("cached refresh token = %q, want the replacement refresh-token-2", got)
	}
	if token != provider.refreshedAccessToken {
		t.Fatalf("unexpected token: got %q want %q", token, provider.refreshedAccessToken)
	}
	if browserCalls != 0 {
		t.Fatalf("expected browser not to be opened, got %d calls", browserCalls)
	}
	if provider.refreshRequests() == 0 {
		t.Fatalf("expected refresh token flow to be exercised")
	}
}

// The band between oauth2's own validity margin and tokenReuseWindow: the
// cache declines to reuse the entry, so AccessToken falls through to the
// refresh grant, but oauth2 still considers the access token valid. The grant
// has to reach the token endpoint anyway, or the caller is handed back the
// about-to-expire token the cache check just rejected.
func TestManagedOIDCTokenSourceRefreshesTokenInsideReuseWindow(t *testing.T) {
	provider := newFakeOIDCProvider(t)
	cachePath := filepathForTest(t, "tokens.json")
	writeTokenCacheForTest(t, cachePath, tokenCache{
		Issuer:       provider.issuer(),
		ClientID:     "authunnel-cli",
		Scopes:       normalizeScopes("openid offline_access"),
		AccessToken:  "nearly-expired-token",
		RefreshToken: provider.validRefreshToken,
		TokenType:    "Bearer",
		// Inside tokenReuseWindow, so the cache will not serve it, and well
		// outside the margin oauth2 applies before it refreshes on its own.
		Expiry: time.Now().Add(tokenReuseWindow / 2),
	})

	source := &managedOIDCTokenSource{
		issuer:      provider.issuer(),
		clientID:    "authunnel-cli",
		scopes:      normalizeScopes("openid offline_access"),
		cachePath:   cachePath,
		httpClient:  provider.server.Client(),
		output:      io.Discard,
		openBrowser: func(context.Context, string) error { t.Fatal("browser must not open"); return nil },
		now:         time.Now,
	}

	token, err := source.AccessToken(context.Background(), true)
	if err != nil {
		t.Fatalf("expected refresh flow to succeed, got error: %v", err)
	}
	if token != provider.refreshedAccessToken {
		t.Fatalf("unexpected token: got %q want %q", token, provider.refreshedAccessToken)
	}
	if provider.refreshRequests() != 1 {
		t.Fatalf("expected exactly one refresh grant, got %d", provider.refreshRequests())
	}
}

// A cache-bypassing request (the client's answer to a server expiry_warning)
// must hit the token endpoint even while the cached access token is still
// valid; otherwise the same token and exp go back and the deadline never moves.
func TestManagedOIDCTokenSourceBypassingCacheRefreshesStillValidToken(t *testing.T) {
	provider := newFakeOIDCProvider(t)
	cachePath := filepathForTest(t, "tokens.json")
	writeTokenCacheForTest(t, cachePath, tokenCache{
		Issuer:       provider.issuer(),
		ClientID:     "authunnel-cli",
		Scopes:       normalizeScopes("openid offline_access"),
		AccessToken:  "still-valid-token",
		RefreshToken: provider.validRefreshToken,
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(2 * time.Minute),
	})

	source := &managedOIDCTokenSource{
		issuer:      provider.issuer(),
		clientID:    "authunnel-cli",
		scopes:      normalizeScopes("openid offline_access"),
		cachePath:   cachePath,
		httpClient:  provider.server.Client(),
		output:      io.Discard,
		openBrowser: func(context.Context, string) error { t.Fatal("browser must not open"); return nil },
		now:         time.Now,
	}

	token, err := source.AccessToken(context.Background(), false)
	if err != nil {
		t.Fatalf("expected forced refresh to succeed, got error: %v", err)
	}
	if token != provider.refreshedAccessToken {
		t.Fatalf("unexpected token: got %q want %q", token, provider.refreshedAccessToken)
	}
	if provider.refreshRequests() != 1 {
		t.Fatalf("expected exactly one refresh grant, got %d", provider.refreshRequests())
	}
}

func TestManagedOIDCTokenSourceFallsBackToInteractiveLoginWhenRefreshFails(t *testing.T) {
	provider := newFakeOIDCProvider(t)
	provider.rejectRefresh = true

	cachePath := filepathForTest(t, "tokens.json")
	cache := tokenCache{
		Issuer:       provider.issuer(),
		ClientID:     "authunnel-cli",
		Scopes:       normalizeScopes("openid offline_access"),
		AccessToken:  "expired-token",
		RefreshToken: provider.validRefreshToken,
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(-time.Minute),
	}
	writeTokenCacheForTest(t, cachePath, cache)

	var output bytes.Buffer
	var browserCalls int
	source := &managedOIDCTokenSource{
		issuer:     provider.issuer(),
		clientID:   "authunnel-cli",
		scopes:     normalizeScopes("openid offline_access"),
		cachePath:  cachePath,
		httpClient: provider.server.Client(),
		output:     &output,
		openBrowser: func(ctx context.Context, authURL string) error {
			browserCalls++
			return provider.completeBrowserAuth(authURL)
		},
		now: time.Now,
	}

	token, err := source.AccessToken(context.Background(), true)
	if err != nil {
		t.Fatalf("expected interactive fallback to succeed, got error: %v", err)
	}
	if token != provider.codeAccessToken {
		t.Fatalf("unexpected token: got %q want %q", token, provider.codeAccessToken)
	}
	if browserCalls != 1 {
		t.Fatalf("expected browser opener to be called once, got %d", browserCalls)
	}
	if provider.codeRequests() == 0 {
		t.Fatalf("expected authorization code exchange to be exercised")
	}
	if !strings.Contains(output.String(), "Open this URL to authenticate:") {
		t.Fatalf("expected auth URL message on configured stderr output, got %q", output.String())
	}
}

func TestManagedOIDCTokenSourceRejectsCallbackStateMismatch(t *testing.T) {
	provider := newFakeOIDCProvider(t)
	provider.redirectState = "wrong-state"

	source := &managedOIDCTokenSource{
		issuer:     provider.issuer(),
		clientID:   "authunnel-cli",
		scopes:     normalizeScopes("openid offline_access"),
		cachePath:  filepathForTest(t, "tokens.json"),
		httpClient: provider.server.Client(),
		output:     io.Discard,
		openBrowser: func(ctx context.Context, authURL string) error {
			return provider.completeBrowserAuth(authURL)
		},
		now: time.Now,
	}

	if _, err := source.AccessToken(context.Background(), true); err == nil || !strings.Contains(err.Error(), "state mismatch") {
		t.Fatalf("expected state mismatch error, got %v", err)
	}
}

func TestManagedOIDCTokenSourceIncludesAudienceAndConfiguredRedirectPortInAuthURL(t *testing.T) {
	provider := newFakeOIDCProvider(t)
	redirectPort := freeLoopbackPortForTest(t)

	source := &managedOIDCTokenSource{
		issuer:       provider.issuer(),
		clientID:     "authunnel-cli",
		audience:     "authunnel-server",
		scopes:       normalizeScopes("openid offline_access"),
		cachePath:    filepathForTest(t, "tokens.json"),
		redirectPort: redirectPort,
		httpClient:   provider.server.Client(),
		output:       io.Discard,
		openBrowser: func(ctx context.Context, authURL string) error {
			parsed, err := url.Parse(authURL)
			if err != nil {
				return err
			}
			if got := parsed.Query().Get("audience"); got != "authunnel-server" {
				t.Fatalf("unexpected audience query parameter: got %q", got)
			}
			redirectURI, err := url.Parse(parsed.Query().Get("redirect_uri"))
			if err != nil {
				return err
			}
			if got := redirectURI.Port(); got != strconv.Itoa(redirectPort) {
				t.Fatalf("unexpected redirect port: got %q want %q", got, strconv.Itoa(redirectPort))
			}
			return provider.completeBrowserAuth(authURL)
		},
		now: time.Now,
	}

	token, err := source.AccessToken(context.Background(), true)
	if err != nil {
		t.Fatalf("expected interactive flow to succeed, got error: %v", err)
	}
	if token != provider.codeAccessToken {
		t.Fatalf("unexpected token: got %q want %q", token, provider.codeAccessToken)
	}
}

func TestManagedOIDCTokenSourceIncludesResourceParameterInAuthURL(t *testing.T) {
	provider := newFakeOIDCProvider(t)

	source := &managedOIDCTokenSource{
		issuer:     provider.issuer(),
		clientID:   "authunnel-cli",
		resource:   "https://authunnel.example/api",
		scopes:     normalizeScopes("openid"),
		cachePath:  filepathForTest(t, "tokens.json"),
		httpClient: provider.server.Client(),
		output:     io.Discard,
		openBrowser: func(ctx context.Context, authURL string) error {
			parsed, err := url.Parse(authURL)
			if err != nil {
				return err
			}
			if got := parsed.Query().Get("resource"); got != "https://authunnel.example/api" {
				t.Fatalf("unexpected resource query parameter: got %q", got)
			}
			// With no audience configured, the Auth0-style parameter must not leak.
			if got := parsed.Query().Get("audience"); got != "" {
				t.Fatalf("audience query parameter should be absent, got %q", got)
			}
			return provider.completeBrowserAuth(authURL)
		},
		now: time.Now,
	}

	token, err := source.AccessToken(context.Background(), true)
	if err != nil {
		t.Fatalf("expected interactive flow to succeed, got error: %v", err)
	}
	if token != provider.codeAccessToken {
		t.Fatalf("unexpected token: got %q want %q", token, provider.codeAccessToken)
	}
}

func TestManagedOIDCTokenSourceFailsClosedWhenRedirectPortInUse(t *testing.T) {
	provider := newFakeOIDCProvider(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	defer listener.Close()

	redirectPort := listener.Addr().(*net.TCPAddr).Port
	browserCalls := 0
	source := &managedOIDCTokenSource{
		issuer:       provider.issuer(),
		clientID:     "authunnel-cli",
		audience:     "authunnel-server",
		scopes:       normalizeScopes("openid offline_access"),
		cachePath:    filepathForTest(t, "tokens.json"),
		redirectPort: redirectPort,
		httpClient:   provider.server.Client(),
		output:       io.Discard,
		openBrowser: func(context.Context, string) error {
			browserCalls++
			return nil
		},
		now: time.Now,
	}

	_, err = source.AccessToken(context.Background(), true)
	if err == nil || !strings.Contains(err.Error(), "listen for OIDC callback") {
		t.Fatalf("expected callback-listener failure, got %v", err)
	}
	if browserCalls != 0 {
		t.Fatalf("expected browser opener not to be called when the redirect port is unavailable")
	}
}

func TestManagedOIDCTokenSourceIgnoresMismatchedCacheAndRunsInteractiveFlow(t *testing.T) {
	provider := newFakeOIDCProvider(t)
	cachePath := filepathForTest(t, "tokens.json")
	writeTokenCacheForTest(t, cachePath, tokenCache{
		Issuer:      "http://other-issuer",
		ClientID:    "other-client",
		Audience:    "other-audience",
		Scopes:      "openid",
		AccessToken: "stale",
		TokenType:   "Bearer",
		Expiry:      time.Now().Add(5 * time.Minute),
	})

	source := &managedOIDCTokenSource{
		issuer:     provider.issuer(),
		clientID:   "authunnel-cli",
		audience:   "authunnel-server",
		scopes:     normalizeScopes("openid offline_access"),
		cachePath:  cachePath,
		httpClient: provider.server.Client(),
		output:     io.Discard,
		openBrowser: func(ctx context.Context, authURL string) error {
			return provider.completeBrowserAuth(authURL)
		},
		now: time.Now,
	}

	token, err := source.AccessToken(context.Background(), true)
	if err != nil {
		t.Fatalf("expected interactive flow to succeed, got error: %v", err)
	}
	if token != provider.codeAccessToken {
		t.Fatalf("unexpected token: got %q want %q", token, provider.codeAccessToken)
	}
}

func TestManagedOIDCTokenSourceIgnoresCacheWhenAudienceChanges(t *testing.T) {
	provider := newFakeOIDCProvider(t)
	cachePath := filepathForTest(t, "tokens.json")
	writeTokenCacheForTest(t, cachePath, tokenCache{
		Issuer:      provider.issuer(),
		ClientID:    "authunnel-cli",
		Audience:    "old-audience",
		Scopes:      normalizeScopes("openid offline_access"),
		AccessToken: "stale",
		TokenType:   "Bearer",
		Expiry:      time.Now().Add(5 * time.Minute),
	})

	source := &managedOIDCTokenSource{
		issuer:     provider.issuer(),
		clientID:   "authunnel-cli",
		audience:   "authunnel-server",
		scopes:     normalizeScopes("openid offline_access"),
		cachePath:  cachePath,
		httpClient: provider.server.Client(),
		output:     io.Discard,
		openBrowser: func(ctx context.Context, authURL string) error {
			return provider.completeBrowserAuth(authURL)
		},
		now: time.Now,
	}

	token, err := source.AccessToken(context.Background(), true)
	if err != nil {
		t.Fatalf("expected interactive flow to succeed, got error: %v", err)
	}
	if token != provider.codeAccessToken {
		t.Fatalf("unexpected token: got %q want %q", token, provider.codeAccessToken)
	}
}

func TestAcquireFileLockAllowsReuseOfExistingLockFile(t *testing.T) {
	lockPath := filepathForTest(t, "tokens.lock")
	if err := os.WriteFile(lockPath, []byte("leftover-data"), 0o600); err != nil {
		t.Fatalf("seed lock file: %v", err)
	}
	release, err := acquireFileLock(context.Background(), lockPath)
	if err != nil {
		t.Fatalf("acquire lock: %v", err)
	}
	defer release()
}

func TestAcquireFileLockCanBeReacquiredAfterHolderProcessExits(t *testing.T) {
	lockPath := filepathForTest(t, "tokens.lock")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=TestAcquireFileLockHelperProcess$")
	cmd.Env = append(os.Environ(),
		"AUTHUNNEL_LOCK_HELPER=1",
		"AUTHUNNEL_LOCK_PATH="+lockPath,
		"AUTHUNNEL_LOCK_HOLD_MS=100",
	)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run helper process: %v\noutput:\n%s", err, string(output))
	}
	if !strings.Contains(string(output), "locked\n") {
		t.Fatalf("helper did not report lock acquisition: %s", string(output))
	}

	release, err := acquireFileLock(context.Background(), lockPath)
	if err != nil {
		t.Fatalf("acquire lock after helper exit: %v", err)
	}
	release()
}

func TestAcquireFileLockReturnsContextErrorWhileLockHeld(t *testing.T) {
	lockPath := filepathForTest(t, "tokens.lock")

	// This test is about Authunnel's lock-acquisition loop, not the OS flock
	// primitive itself. The helper process holds the lock so the parent sees
	// EWOULDBLOCK/EAGAIN from LOCK_NB, exercises the 100 ms retry path, and
	// then proves the ctx.Done() branch can interrupt a contended acquisition.
	helperCtx, stopHelper := context.WithTimeout(context.Background(), 5*time.Second)
	defer stopHelper()
	cmd := exec.CommandContext(helperCtx, os.Args[0], "-test.run=TestAcquireFileLockHelperProcess$")
	cmd.Env = append(os.Environ(),
		"AUTHUNNEL_LOCK_HELPER=1",
		"AUTHUNNEL_LOCK_PATH="+lockPath,
		"AUTHUNNEL_LOCK_HOLD_MS=2000",
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("open helper stdout pipe: %v", err)
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper process: %v", err)
	}
	var waitErr error
	waitDone := make(chan struct{})
	go func() {
		waitErr = cmd.Wait()
		close(waitDone)
	}()
	t.Cleanup(func() {
		stopHelper()
		select {
		case <-waitDone:
		case <-time.After(time.Second):
			_ = cmd.Process.Kill()
			select {
			case <-waitDone:
			case <-time.After(time.Second):
			}
		}
	})

	lockedCh := make(chan error, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		if scanner.Scan() {
			if scanner.Text() == "locked" {
				lockedCh <- nil
				return
			}
			lockedCh <- fmt.Errorf("unexpected helper stdout line %q", scanner.Text())
			return
		}
		if err := scanner.Err(); err != nil {
			lockedCh <- err
			return
		}
		lockedCh <- io.EOF
	}()

	select {
	case err := <-lockedCh:
		if err != nil {
			t.Fatalf("helper did not report lock acquisition: %v", err)
		}
	case <-waitDone:
		t.Fatalf("helper exited before reporting lock acquisition: %v", waitErr)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for helper lock acquisition")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	release, err := acquireFileLock(ctx, lockPath)
	if release != nil {
		release()
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("acquireFileLock under contention error = %v, want %v", err, context.DeadlineExceeded)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("acquireFileLock returned too slowly after context timeout: %s", elapsed)
	}
}

func TestAcquireFileLockHelperProcess(t *testing.T) {
	if os.Getenv("AUTHUNNEL_LOCK_HELPER") != "1" {
		return
	}
	lockPath := os.Getenv("AUTHUNNEL_LOCK_PATH")
	if lockPath == "" {
		t.Fatal("AUTHUNNEL_LOCK_PATH is required")
	}
	release, err := acquireFileLock(context.Background(), lockPath)
	if err != nil {
		t.Fatalf("helper acquire lock: %v", err)
	}
	defer release()
	_, _ = os.Stdout.WriteString("locked\n")
	holdDuration, err := time.ParseDuration(os.Getenv("AUTHUNNEL_LOCK_HOLD_MS") + "ms")
	if err != nil {
		t.Fatalf("parse AUTHUNNEL_LOCK_HOLD_MS: %v", err)
	}
	time.Sleep(holdDuration)
}

type fakeOIDCProvider struct {
	t *testing.T

	server *httptest.Server

	mu sync.Mutex

	lastCodeChallenge   string
	redirectState       string
	rejectRefresh       bool
	rotateRefreshTokens bool

	validRefreshToken    string
	refreshedAccessToken string
	codeAccessToken      string

	tokenRequestCount   int
	refreshRequestCount int
	codeRequestCount    int
}

func newFakeOIDCProvider(t *testing.T) *fakeOIDCProvider {
	t.Helper()
	provider := &fakeOIDCProvider{
		t:                    t,
		validRefreshToken:    "refresh-token-1",
		refreshedAccessToken: "refreshed-access-token",
		codeAccessToken:      "interactive-access-token",
	}

	var issuer string
	server := newIPv4TestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/issuer/.well-known/openid-configuration":
			writeJSONForTest(t, w, map[string]string{
				"issuer":                 issuer,
				"authorization_endpoint": issuer + "/auth",
				"token_endpoint":         issuer + "/token",
			})
		case "/auth", "/issuer/auth":
			provider.handleAuthorize(w, r)
		case "/token", "/issuer/token":
			provider.handleToken(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	provider.server = server
	issuer = server.URL + "/issuer"
	return provider
}

func (p *fakeOIDCProvider) issuer() string {
	return p.server.URL + "/issuer"
}

func (p *fakeOIDCProvider) tokenRequests() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tokenRequestCount
}

func (p *fakeOIDCProvider) refreshRequests() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.refreshRequestCount
}

func (p *fakeOIDCProvider) codeRequests() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.codeRequestCount
}

func (p *fakeOIDCProvider) completeBrowserAuth(authURL string) error {
	parsed, err := url.Parse(authURL)
	if err != nil {
		return err
	}
	query := parsed.Query()

	p.mu.Lock()
	p.lastCodeChallenge = query.Get("code_challenge")
	state := query.Get("state")
	if p.redirectState != "" {
		state = p.redirectState
	}
	p.mu.Unlock()

	callbackURL, err := url.Parse(query.Get("redirect_uri"))
	if err != nil {
		return err
	}
	values := callbackURL.Query()
	values.Set("code", "auth-code-1")
	values.Set("state", state)
	callbackURL.RawQuery = values.Encode()

	client := p.server.Client()
	deadline := time.Now().Add(2 * time.Second)
	for {
		callbackResp, err := client.Get(callbackURL.String())
		if err == nil {
			defer callbackResp.Body.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return err
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (p *fakeOIDCProvider) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	p.mu.Lock()
	p.lastCodeChallenge = query.Get("code_challenge")
	redirectState := query.Get("state")
	if p.redirectState != "" {
		redirectState = p.redirectState
	}
	p.mu.Unlock()

	redirectURI := query.Get("redirect_uri")
	callbackURL, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	values := callbackURL.Query()
	values.Set("code", "auth-code-1")
	values.Set("state", redirectState)
	callbackURL.RawQuery = values.Encode()
	http.Redirect(w, r, callbackURL.String(), http.StatusFound)
}

func (p *fakeOIDCProvider) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	p.mu.Lock()
	p.tokenRequestCount++
	defer p.mu.Unlock()

	switch r.Form.Get("grant_type") {
	case "authorization_code":
		p.codeRequestCount++
		if r.Form.Get("code") != "auth-code-1" {
			http.Error(w, "invalid code", http.StatusBadRequest)
			return
		}
		verifier := r.Form.Get("code_verifier")
		hashed := sha256.Sum256([]byte(verifier))
		if got := base64.RawURLEncoding.EncodeToString(hashed[:]); got != p.lastCodeChallenge {
			http.Error(w, "invalid code verifier", http.StatusBadRequest)
			return
		}
		writeJSONForTest(p.t, w, map[string]any{
			"access_token":  p.codeAccessToken,
			"refresh_token": p.validRefreshToken,
			"token_type":    "Bearer",
			"expires_in":    3600,
		})
	case "refresh_token":
		p.refreshRequestCount++
		if p.rejectRefresh {
			http.Error(w, "refresh rejected", http.StatusBadRequest)
			return
		}
		if r.Form.Get("refresh_token") != p.validRefreshToken {
			http.Error(w, "invalid refresh token", http.StatusBadRequest)
			return
		}
		if p.rotateRefreshTokens {
			p.validRefreshToken = fmt.Sprintf("refresh-token-%d", p.refreshRequestCount+1)
		}
		writeJSONForTest(p.t, w, map[string]any{
			"access_token":  p.refreshedAccessToken,
			"refresh_token": p.validRefreshToken,
			"token_type":    "Bearer",
			"expires_in":    3600,
		})
	default:
		http.Error(w, "unsupported grant type", http.StatusBadRequest)
	}
}

func writeTokenCacheForTest(t *testing.T, path string, cache tokenCache) {
	t.Helper()
	data, err := json.Marshal(cache)
	if err != nil {
		t.Fatalf("marshal cache: %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write cache: %v", err)
	}
}

func writeJSONForTest(t *testing.T, w http.ResponseWriter, payload any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		t.Fatalf("encode JSON: %v", err)
	}
}

func filepathForTest(t *testing.T, name string) string {
	t.Helper()
	return path.Join(t.TempDir(), name)
}

func freeLoopbackPortForTest(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

func newIPv4TestServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on IPv4 loopback: %v", err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
	return server
}

func newIPv4TLSTestServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on IPv4 loopback: %v", err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.Listener = listener
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

// TestParseClientConfigRejectsAccessTokenFlag locks in the removal of the
// --access-token command-line option. Bearer tokens passed as flags are
// visible via process listings and shell history; ACCESS_TOKEN must be
// supplied through the environment instead.
func TestParseClientConfigRejectsAccessTokenFlag(t *testing.T) {
	_, err := parseClientConfig(
		[]string{"--access-token", "tok123", "--tunnel-url", "https://tunnel.example/protected/tunnel"},
		func(string) string { return "" },
	)
	if err == nil {
		t.Fatal("parseClientConfig accepted removed --access-token flag, want error")
	}
	if !strings.Contains(err.Error(), "access-token") {
		t.Fatalf("error %q does not mention the removed flag", err.Error())
	}
}

// readTokenCacheForTest reads the cache back so a test can assert on what was
// written, not only on what was returned.
func readTokenCacheForTest(t *testing.T, path string) tokenCache {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read token cache: %v", err)
	}
	cache := tokenCache{}
	if err := json.Unmarshal(data, &cache); err != nil {
		t.Fatalf("parse token cache: %v", err)
	}
	return cache
}

// readBodyForTest reads a bounded request body for fixtures that record what an
// endpoint received.
func readBodyForTest(t *testing.T, r *http.Request) string {
	t.Helper()
	body, err := io.ReadAll(io.LimitReader(r.Body, 8*1024))
	if err != nil {
		t.Fatalf("read request body: %v", err)
	}
	return string(body)
}
