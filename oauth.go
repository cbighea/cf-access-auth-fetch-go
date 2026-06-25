package cfaccess

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func (m *Manager) ensureClient(ctx context.Context, metadata AuthorizationServerMetadata, resourceURL, redirectURI string) (*ClientMetadata, error) {
	staticClient, err := m.resolveStaticClient(metadata.Issuer, resourceURL)
	if err != nil {
		return nil, err
	}
	if staticClient != nil {
		return &ClientMetadata{
			ClientID:     staticClient.ClientID,
			ClientSecret: staticClient.ClientSecret,
			RedirectURIs: []string{redirectURI},
		}, nil
	}
	existing, err := m.store.Load(ctx, resourceURL)
	if err != nil {
		return nil, err
	}
	if existing != nil && existing.Client != nil && existing.Issuer == metadata.Issuer {
		return existing.Client, nil
	}
	if metadata.RegistrationEndpoint == "" {
		return nil, &OAuthError{Message: "authorization server does not advertise dynamic client registration and no static client is configured"}
	}
	payload := map[string]any{
		"client_name":                m.clientName,
		"redirect_uris":              []string{redirectURI},
		"token_endpoint_auth_method": "none",
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, metadata.RegistrationEndpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	response, err := m.httpClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	var responseBody map[string]any
	_ = json.NewDecoder(response.Body).Decode(&responseBody)
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, &OAuthError{Message: "dynamic client registration failed", Code: stringValue(responseBody["error"]), Status: response.StatusCode}
	}
	clientID := stringValue(responseBody["client_id"])
	if clientID == "" {
		return nil, &OAuthError{Message: "dynamic client registration failed"}
	}
	return &ClientMetadata{
		ClientID:              clientID,
		ClientSecret:          stringValue(responseBody["client_secret"]),
		ClientIDIssuedAt:      int64Value(responseBody["client_id_issued_at"]),
		ClientSecretExpiresAt: int64Value(responseBody["client_secret_expires_at"]),
		RedirectURIs:          stringSlice(responseBody["redirect_uris"], []string{redirectURI}),
		RegisteredAt:          m.clock().Unix(),
		Raw:                   responseBody,
	}, nil
}

func (m *Manager) resolveStaticClient(issuer, resourceURL string) (*StaticClient, error) {
	if m.staticClientProvider != nil {
		return m.staticClientProvider(issuer, resourceURL)
	}
	return m.staticClient, nil
}

func (m *Manager) clientFromRecordOrStatic(record *TokenRecord, metadata AuthorizationServerMetadata, resourceURL string) (*ClientMetadata, error) {
	staticClient, err := m.resolveStaticClient(metadata.Issuer, resourceURL)
	if err != nil {
		return nil, err
	}
	if staticClient != nil {
		return &ClientMetadata{ClientID: staticClient.ClientID, ClientSecret: staticClient.ClientSecret}, nil
	}
	return record.Client, nil
}

func (m *Manager) exchangeCode(ctx context.Context, metadata AuthorizationServerMetadata, client *ClientMetadata, resourceURL, redirectURI, code, verifier string) (map[string]any, error) {
	return m.postForm(ctx, metadata.TokenEndpoint, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
		"client_id":     {client.ClientID},
		"resource":      {resourceURL},
	}, client.ClientSecret)
}

func (m *Manager) postForm(ctx context.Context, target string, values url.Values, clientSecret string) (map[string]any, error) {
	if err := m.assertSecureURL(target); err != nil {
		return nil, err
	}
	if clientSecret != "" {
		values.Set("client_secret", clientSecret)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(values.Encode()))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := m.httpClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(response.Body).Decode(&body)
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, &OAuthError{Message: "OAuth token request failed", Code: stringValue(body["error"]), Status: response.StatusCode}
	}
	return body, nil
}

func (m *Manager) tokenRecord(resourceURL string, metadata AuthorizationServerMetadata, client *ClientMetadata, tokenResponse map[string]any) (*TokenRecord, error) {
	accessToken := stringValue(tokenResponse["access_token"])
	if accessToken == "" {
		return nil, &OAuthError{Message: "token response is missing access_token"}
	}
	tokenType := stringValue(tokenResponse["token_type"])
	if tokenType == "" {
		return nil, &OAuthError{Message: "token response is missing token_type"}
	}
	if !strings.EqualFold(tokenType, "Bearer") {
		return nil, &OAuthError{Message: "token response returned unsupported token_type", Code: "unsupported_token_type"}
	}
	expiresIn := int64Value(tokenResponse["expires_in"])
	var expiresAt int64
	if expiresIn > 0 {
		expiresAt = m.clock().Add(time.Duration(expiresIn) * time.Second).Unix()
	}
	return &TokenRecord{
		ResourceURL:               resourceURL,
		AccessToken:               accessToken,
		RefreshToken:              stringValue(tokenResponse["refresh_token"]),
		TokenType:                 "Bearer",
		ExpiresAt:                 expiresAt,
		Scope:                     stringValue(tokenResponse["scope"]),
		Issuer:                    metadata.Issuer,
		Client:                    client,
		DynamicClientRegisteredAt: client.RegisteredAt,
		Raw:                       tokenResponse,
	}, nil
}

func GeneratePKCE() (verifier string, challenge string, err error) {
	verifier, err = randomString(64)
	if err != nil {
		return "", "", err
	}
	hash := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(hash[:])
	return verifier, challenge, nil
}

func authorizationURL(metadata AuthorizationServerMetadata, client *ClientMetadata, resourceURL, redirectURI, state, codeChallenge string, scopes []string) (string, error) {
	parsed, err := url.Parse(metadata.AuthorizationEndpoint)
	if err != nil {
		return "", err
	}
	query := parsed.Query()
	query.Set("response_type", "code")
	query.Set("client_id", client.ClientID)
	query.Set("redirect_uri", redirectURI)
	query.Set("state", state)
	query.Set("code_challenge", codeChallenge)
	query.Set("code_challenge_method", "S256")
	query.Set("resource", resourceURL)
	if len(scopes) > 0 {
		query.Set("scope", strings.Join(scopes, " "))
	}
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

func randomString(size int) (string, error) {
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}
