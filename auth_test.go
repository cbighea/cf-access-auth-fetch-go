package cfaccess

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseWWWAuthenticate(t *testing.T) {
	parsed := ParseWWWAuthenticate(`Basic realm="legacy", Bearer realm="access", resource_metadata="https://app.example/.well-known/oauth-protected-resource/api"`)
	if len(parsed) != 2 {
		t.Fatalf("expected 2 challenges, got %d", len(parsed))
	}
	if parsed[1].Scheme != "bearer" {
		t.Fatalf("expected bearer challenge, got %q", parsed[1].Scheme)
	}
	if parsed[1].Params["resource_metadata"] != "https://app.example/.well-known/oauth-protected-resource/api" {
		t.Fatalf("unexpected resource metadata: %q", parsed[1].Params["resource_metadata"])
	}
}

func TestParseWWWAuthenticateQuotedComma(t *testing.T) {
	parsed := ParseWWWAuthenticate(`Bearer realm="access", error_description="needs login, then retry", resource_metadata="https://app.example/.well-known/oauth-protected-resource/api"`)
	if len(parsed) != 1 {
		t.Fatalf("expected 1 challenge, got %d", len(parsed))
	}
	if parsed[0].Params["error_description"] != "needs login, then retry" {
		t.Fatalf("unexpected error description: %q", parsed[0].Params["error_description"])
	}
}

func TestProtectedResourceMetadataURL(t *testing.T) {
	got := ProtectedResourceMetadataURL("https://app.example/api/v1?tenant=a")
	want := "https://app.example/.well-known/oauth-protected-resource/api/v1?tenant=a"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestAuthorizationServerMetadataURL(t *testing.T) {
	got := AuthorizationServerMetadataURL("https://issuer.example/tenant?ignored=true#fragment")
	want := "https://issuer.example/.well-known/oauth-authorization-server/tenant"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestGeneratePKCE(t *testing.T) {
	verifier, challenge, err := GeneratePKCE()
	if err != nil {
		t.Fatal(err)
	}
	if verifier == "" || challenge == "" || verifier == challenge {
		t.Fatalf("invalid PKCE pair")
	}
}

func TestTransportDiscoversRegistersLogsInAndRetries(t *testing.T) {
	fixture := newFixture(t, false)
	defer fixture.close()

	store := NewMemoryTokenStore()
	manager := NewManager(Options{
		Store:             store,
		AllowInsecureHTTP: true,
		OpenBrowser: func(context.Context, string) error {
			return nil
		},
		AuthorizationCodeProvider: func(_ context.Context, authorizationURL, _ string) (string, error) {
			parsed, err := url.Parse(authorizationURL)
			if err != nil {
				return "", err
			}
			if parsed.Query().Get("resource") != fixture.resourceURL {
				t.Fatalf("authorization URL missing resource")
			}
			if parsed.Query().Get("code_challenge_method") != "S256" {
				t.Fatalf("authorization URL missing S256 PKCE method")
			}
			if parsed.Query().Get("code_challenge") == "" {
				t.Fatalf("authorization URL missing code challenge")
			}
			return "code-1", nil
		},
	})
	client := &http.Client{Transport: &Transport{Manager: manager}}
	response, err := client.Get(fixture.resourceURL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusOK || string(body) != "ok:access-1" {
		t.Fatalf("unexpected response %d %q", response.StatusCode, body)
	}
	if fixture.requests["register"] != 1 {
		t.Fatalf("expected one DCR request")
	}
	if fixture.requests["token"] != 1 {
		t.Fatalf("expected one token request")
	}
	if fixture.lastTokenRequest.Get("resource") != fixture.resourceURL {
		t.Fatalf("token request missing resource")
	}
}

func TestRefreshesExpiredTokenBeforeRequest(t *testing.T) {
	fixture := newFixture(t, false)
	defer fixture.close()
	store := NewMemoryTokenStore()
	err := store.Save(context.Background(), &TokenRecord{
		ResourceURL:  fixture.resourceURL,
		AccessToken:  "expired",
		RefreshToken: "refresh-1",
		TokenType:    "Bearer",
		ExpiresAt:    1,
		Issuer:       fixture.baseURL,
		Client:       &ClientMetadata{ClientID: "client-1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	manager := NewManager(Options{
		Store:             store,
		AllowInsecureHTTP: true,
		Clock: func() time.Time {
			return time.Unix(100, 0)
		},
	})
	token, err := manager.GetToken(context.Background(), fixture.resourceURL)
	if err != nil {
		t.Fatal(err)
	}
	if token != "access-2" {
		t.Fatalf("got token %q", token)
	}
	if fixture.lastTokenRequest.Get("grant_type") != "refresh_token" {
		t.Fatalf("expected refresh grant")
	}
	if fixture.lastTokenRequest.Get("resource") != fixture.resourceURL {
		t.Fatalf("refresh request missing resource")
	}
}

func TestInvalidRefreshClearsTokenState(t *testing.T) {
	fixture := newFixture(t, true)
	defer fixture.close()
	store := NewMemoryTokenStore()
	err := store.Save(context.Background(), &TokenRecord{
		ResourceURL:  fixture.resourceURL,
		AccessToken:  "expired",
		RefreshToken: "refresh-1",
		TokenType:    "Bearer",
		ExpiresAt:    1,
		Issuer:       fixture.baseURL,
		Client:       &ClientMetadata{ClientID: "client-1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	manager := NewManager(Options{
		Store:             store,
		AllowInsecureHTTP: true,
		Clock: func() time.Time {
			return time.Unix(100, 0)
		},
	})
	_, err = manager.Refresh(context.Background(), fixture.resourceURL)
	if !errors.Is(err, ErrInteractionRequired) {
		t.Fatalf("expected interaction required, got %v", err)
	}
	record, err := store.Load(context.Background(), fixture.resourceURL)
	if err != nil {
		t.Fatal(err)
	}
	if record != nil {
		t.Fatalf("expected token state to be cleared")
	}
}

func TestRejectsInsecureNonLoopbackTokenUse(t *testing.T) {
	store := NewMemoryTokenStore()
	err := store.Save(context.Background(), &TokenRecord{
		ResourceURL: "http://example.com/protected",
		AccessToken: "access",
		TokenType:   "Bearer",
		Issuer:      "http://example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	manager := NewManager(Options{Store: store})
	_, err = manager.GetToken(context.Background(), "http://example.com/protected")
	if !errors.Is(err, ErrMetadata) {
		t.Fatalf("expected metadata error, got %v", err)
	}
}

func TestRejectsAuthorizationServerIssuerMismatch(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resourceURL := server.URL + "/protected"
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource/protected":
			writeJSON(w, map[string]any{
				"resource":              resourceURL,
				"authorization_servers": []string{server.URL},
			})
		case "/.well-known/oauth-authorization-server":
			writeJSON(w, map[string]any{
				"issuer":                 server.URL + "/wrong",
				"authorization_endpoint": server.URL + "/authorize",
				"token_endpoint":         server.URL + "/token",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	resourceURL := server.URL + "/protected"

	manager := NewManager(Options{AllowInsecureHTTP: true})
	_, err := manager.Metadata(context.Background(), resourceURL, MetadataOptions{})
	if !errors.Is(err, ErrMetadata) || !strings.Contains(err.Error(), "issuer mismatch") {
		t.Fatalf("expected issuer mismatch, got %v", err)
	}
}

func TestRejectsAuthorizationServerIssuerQueryOrFragment(t *testing.T) {
	for _, issuerSuffix := range []string{"?tenant=a", "#fragment"} {
		t.Run(issuerSuffix, func(t *testing.T) {
			var server *httptest.Server
			server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				resourceURL := server.URL + "/protected"
				switch r.URL.Path {
				case "/.well-known/oauth-protected-resource/protected":
					writeJSON(w, map[string]any{
						"resource":              resourceURL,
						"authorization_servers": []string{server.URL + issuerSuffix},
					})
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			manager := NewManager(Options{AllowInsecureHTTP: true})
			_, err := manager.Metadata(context.Background(), server.URL+"/protected", MetadataOptions{})
			if !errors.Is(err, ErrMetadata) || !strings.Contains(err.Error(), "query or fragment") {
				t.Fatalf("expected issuer query/fragment rejection, got %v", err)
			}
		})
	}
}

func TestRejectsUnsupportedBearerMethod(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resourceURL := server.URL + "/protected"
		if r.URL.Path != "/.well-known/oauth-protected-resource/protected" {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, map[string]any{
			"resource":                 resourceURL,
			"authorization_servers":    []string{server.URL},
			"bearer_methods_supported": []string{"body"},
		})
	}))
	defer server.Close()
	resourceURL := server.URL + "/protected"

	manager := NewManager(Options{AllowInsecureHTTP: true})
	_, err := manager.Metadata(context.Background(), resourceURL, MetadataOptions{})
	if !errors.Is(err, ErrMetadata) || !strings.Contains(err.Error(), "Authorization header") {
		t.Fatalf("expected bearer method rejection, got %v", err)
	}
}

func TestRejectsMissingTokenType(t *testing.T) {
	manager := NewManager(Options{Store: NewMemoryTokenStore()})
	_, err := manager.tokenRecord(
		"https://app.example/protected",
		AuthorizationServerMetadata{Issuer: "https://app.example"},
		&ClientMetadata{ClientID: "client-1"},
		map[string]any{"access_token": "access"},
	)
	var oauthErr *OAuthError
	if !errors.As(err, &oauthErr) || !strings.Contains(oauthErr.Error(), "token_type") {
		t.Fatalf("expected missing token_type error, got %v", err)
	}
}

func TestRejectsUnsupportedTokenType(t *testing.T) {
	manager := NewManager(Options{Store: NewMemoryTokenStore()})
	_, err := manager.tokenRecord(
		"https://app.example/protected",
		AuthorizationServerMetadata{Issuer: "https://app.example"},
		&ClientMetadata{ClientID: "client-1"},
		map[string]any{"access_token": "access", "token_type": "MAC"},
	)
	var oauthErr *OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Code != "unsupported_token_type" {
		t.Fatalf("expected unsupported token type error, got %v", err)
	}
}

func TestFileTokenStorePermissions(t *testing.T) {
	store := NewFileTokenStore(filepath.Join(t.TempDir(), "tokens.json"))
	err := store.Save(context.Background(), &TokenRecord{
		ResourceURL: "https://app.example/api",
		AccessToken: "access",
		TokenType:   "Bearer",
		Issuer:      "https://app.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(store.Path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("got permissions %o", info.Mode().Perm())
	}
}

type fixture struct {
	baseURL          string
	resourceURL      string
	server           *httptest.Server
	requests         map[string]int
	lastTokenRequest url.Values
	invalidRefresh   bool
	mu               sync.Mutex
}

func newFixture(t *testing.T, invalidRefresh bool) *fixture {
	t.Helper()
	f := &fixture{
		requests:         map[string]int{},
		lastTokenRequest: url.Values{},
		invalidRefresh:   invalidRefresh,
	}
	f.server = httptest.NewServer(http.HandlerFunc(f.handle))
	f.baseURL = f.server.URL
	f.resourceURL = f.baseURL + "/protected"
	return f
}

func (f *fixture) close() {
	f.server.Close()
}

func (f *fixture) handle(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/protected":
		f.increment("protected")
		authorization := r.Header.Get("Authorization")
		if authorization == "Bearer access-1" || authorization == "Bearer access-2" {
			_, _ = w.Write([]byte("ok:" + strings.TrimPrefix(authorization, "Bearer ")))
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="access", resource_metadata="`+f.baseURL+`/.well-known/oauth-protected-resource/protected"`)
		http.Error(w, "auth required", http.StatusUnauthorized)
	case "/.well-known/oauth-protected-resource/protected":
		writeJSON(w, map[string]any{
			"resource":                 f.resourceURL,
			"authorization_servers":    []string{f.baseURL},
			"bearer_methods_supported": []string{"header"},
		})
	case "/.well-known/oauth-authorization-server":
		writeJSON(w, map[string]any{
			"issuer":                                f.baseURL,
			"authorization_endpoint":                f.baseURL + "/authorize",
			"token_endpoint":                        f.baseURL + "/token",
			"registration_endpoint":                 f.baseURL + "/register",
			"code_challenge_methods_supported":      []string{"S256"},
			"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
			"response_types_supported":              []string{"code"},
			"token_endpoint_auth_methods_supported": []string{"none"},
		})
	case "/register":
		f.increment("register")
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		writeJSON(w, map[string]any{
			"client_id":     "client-1",
			"redirect_uris": payload["redirect_uris"],
		})
	case "/token":
		f.increment("token")
		body, _ := io.ReadAll(r.Body)
		values, _ := url.ParseQuery(string(body))
		f.mu.Lock()
		f.lastTokenRequest = values
		f.mu.Unlock()
		if values.Get("client_id") != "client-1" {
			http.Error(w, "bad client", http.StatusBadRequest)
			return
		}
		switch values.Get("grant_type") {
		case "authorization_code":
			if values.Get("code") != "code-1" || values.Get("resource") != f.resourceURL {
				http.Error(w, "bad token request", http.StatusBadRequest)
				return
			}
			writeJSON(w, map[string]any{
				"access_token":  "access-1",
				"refresh_token": "refresh-1",
				"token_type":    "Bearer",
				"expires_in":    3600,
				"scope":         "openid",
			})
		case "refresh_token":
			if f.invalidRefresh {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant"})
				return
			}
			if values.Get("resource") != f.resourceURL {
				http.Error(w, "missing resource", http.StatusBadRequest)
				return
			}
			writeJSON(w, map[string]any{
				"access_token":  "access-2",
				"refresh_token": "refresh-2",
				"token_type":    "Bearer",
				"expires_in":    3600,
			})
		default:
			http.Error(w, "bad grant", http.StatusBadRequest)
		}
	default:
		http.NotFound(w, r)
	}
}

func (f *fixture) increment(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests[key]++
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Cache-Control", "max-age=60")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}
