package main

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"authunnel/internal/authmeta"
)

// redirectURIOfLogin runs an interactive login only as far as the authorization
// URL and returns that URL's redirect_uri: the opener records it and cancels, so
// nothing waits for a browser. The redirect_uri is what the authorization server
// matches against its registered callbacks, so it is the observable that matters.
func redirectURIOfLogin(t *testing.T, source *managedOIDCTokenSource) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var authURL string
	source.openBrowser = func(_ context.Context, u string) error {
		authURL = u
		cancel()
		return nil
	}
	if _, err := source.interactiveToken(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("interactiveToken = %v, want it to stop at the cancelled login", err)
	}
	parsed, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("parse authorization URL %q: %v", authURL, err)
	}
	return parsed.Query().Get("redirect_uri")
}

func callbackURIForPort(port int) string {
	return "http://127.0.0.1:" + strconv.Itoa(port) + "/callback"
}

// TestPublishedRedirectPortIsWhereTheCallbackListens is the feature: a client given
// only a tunnel URL listens on the port the tunnel server publishes, so an
// authorization server that matches the callback exactly accepts it.
func TestPublishedRedirectPortIsWhereTheCallbackListens(t *testing.T) {
	port := freeLoopbackPortForTest(t)
	fixture := newDiscoveryFixture(t)
	fixture.setDocument(func(d *authmeta.ProtectedResource) { d.RedirectPort = port })

	source := fixture.discoverySource(t, failingOpener(t))
	if got, want := redirectURIOfLogin(t, source), callbackURIForPort(port); got != want {
		t.Fatalf("redirect_uri = %q, want %q", got, want)
	}
}

// TestConfiguredRedirectPortWinsOverThePublishedOne keeps the rule every hint
// follows, and the half of it that is easy to get wrong: a published value the
// client will not use is not judged either, so an unusable one cannot break a
// client that brought its own port.
func TestConfiguredRedirectPortWinsOverThePublishedOne(t *testing.T) {
	configured := freeLoopbackPortForTest(t)
	fixture := newDiscoveryFixture(t)
	fixture.setDocument(func(d *authmeta.ProtectedResource) { d.RedirectPort = 80 })

	source := fixture.discoverySource(t, failingOpener(t))
	source.redirectPort = configured
	if got, want := redirectURIOfLogin(t, source), callbackURIForPort(configured); got != want {
		t.Fatalf("redirect_uri = %q, want the configured port's %q", got, want)
	}
}

// TestDiscoveryRefusesAnUnusableRedirectPort holds the published port to the
// --oidc-redirect-port rule, and fails resolution rather than quietly falling back
// to a random port: the operator published a port because the authorization server
// needs that one, so a random port would only fail later, at the IdP, less clearly.
func TestDiscoveryRefusesAnUnusableRedirectPort(t *testing.T) {
	for _, port := range []int{80, 1023, 65536, -1} {
		t.Run(strconv.Itoa(port), func(t *testing.T) {
			fixture := newDiscoveryFixture(t)
			fixture.setDocument(func(d *authmeta.ProtectedResource) { d.RedirectPort = port })

			source := fixture.discoverySource(t, failingOpener(t))
			err := source.resolve(context.Background())
			if err == nil {
				t.Fatalf("expected published port %d to be refused", port)
			}
			if !strings.Contains(err.Error(), "authunnel_redirect_port") {
				t.Fatalf("error = %v, want it to name the field", err)
			}
		})
	}
}

// TestTakenPublishedPortFailsBeforeTheLogin pins the property the safety argument
// rests on: a published port that is already in use ends the login before any
// authorization request exists — failingOpener fails the test if one is made — and
// the error says where the port came from and how to override it.
func TestTakenPublishedPortFailsBeforeTheLogin(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("occupy a loopback port: %v", err)
	}
	defer occupied.Close()
	port := occupied.Addr().(*net.TCPAddr).Port

	fixture := newDiscoveryFixture(t)
	fixture.setDocument(func(d *authmeta.ProtectedResource) { d.RedirectPort = port })

	source := fixture.discoverySource(t, failingOpener(t))
	_, err = source.interactiveToken(context.Background())
	if err == nil {
		t.Fatal("expected a taken published port to fail the login")
	}
	for _, want := range []string{strconv.Itoa(port), "authunnel_redirect_port", "--oidc-redirect-port"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error = %v, want it to mention %q", err, want)
		}
	}
}
