package cfaccess

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"
)

func NewManager(options Options) *Manager {
	store := options.Store
	if store == nil {
		store = NewFileTokenStore("")
	}
	httpClient := options.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	tokenSkew := options.TokenSkew
	if tokenSkew == 0 {
		tokenSkew = 60 * time.Second
	}
	openBrowser := options.OpenBrowser
	if openBrowser == nil {
		openBrowser = defaultOpenBrowser
	}
	clock := options.Clock
	if clock == nil {
		clock = time.Now
	}
	clientName := options.ClientName
	if clientName == "" {
		clientName = "cf-access-auth-fetch-go"
	}
	return &Manager{
		store:                     store,
		httpClient:                httpClient,
		tokenSkew:                 tokenSkew,
		allowInsecureHTTP:         options.AllowInsecureHTTP,
		staticClient:              options.StaticClient,
		staticClientProvider:      options.StaticClientProvider,
		openBrowser:               openBrowser,
		authorizationCodeProvider: options.AuthorizationCodeProvider,
		defaultScopes:             options.DefaultScopes,
		clientName:                clientName,
		clock:                     clock,
		resourceCache:             map[string]cachedResourceMetadata{},
		serverCache:               map[string]cachedAuthorizationServerMetadata{},
	}
}

func (m *Manager) Login(ctx context.Context, resourceURL string, options LoginOptions) (*TokenRecord, error) {
	resource, err := normalizeResourceURL(resourceURL)
	if err != nil {
		return nil, err
	}
	if err := m.assertSecureURL(resource); err != nil {
		return nil, err
	}
	metadata, err := m.Metadata(ctx, resource, MetadataOptions{WWWAuthenticate: options.WWWAuthenticate})
	if err != nil {
		return nil, err
	}
	scopes := options.Scopes
	if scopes == nil {
		scopes = m.defaultScopes
	}
	state, err := randomString(32)
	if err != nil {
		return nil, err
	}

	var loopback *loopbackServer
	redirectURI := options.RedirectURI
	if redirectURI == "" && m.authorizationCodeProvider == nil {
		loopback, err = startLoopbackServer(ctx, state)
		if err != nil {
			return nil, err
		}
		redirectURI = loopback.redirectURI
	}
	if redirectURI == "" {
		redirectURI = "http://127.0.0.1/callback"
	}
	if loopback != nil {
		defer loopback.close(context.Background())
	}

	client, err := m.ensureClient(ctx, metadata.AuthorizationServer, resource, redirectURI)
	if err != nil {
		return nil, err
	}
	verifier, challenge, err := GeneratePKCE()
	if err != nil {
		return nil, err
	}
	authorizationURL, err := authorizationURL(metadata.AuthorizationServer, client, resource, redirectURI, state, challenge, scopes)
	if err != nil {
		return nil, err
	}
	if err := m.openBrowser(ctx, authorizationURL); err != nil {
		return nil, err
	}
	var code string
	if m.authorizationCodeProvider != nil {
		code, err = m.authorizationCodeProvider(ctx, authorizationURL, redirectURI)
	} else {
		code, err = loopback.waitForCode(ctx)
	}
	if err != nil {
		return nil, err
	}
	tokenResponse, err := m.exchangeCode(ctx, metadata.AuthorizationServer, client, resource, redirectURI, code, verifier)
	if err != nil {
		return nil, err
	}
	record, err := m.tokenRecord(resource, metadata.AuthorizationServer, client, tokenResponse)
	if err != nil {
		return nil, err
	}
	if err := m.store.Save(ctx, record); err != nil {
		return nil, err
	}
	return record, nil
}

func (m *Manager) Logout(ctx context.Context, resourceURL string) error {
	resource, err := normalizeResourceURL(resourceURL)
	if err != nil {
		return err
	}
	if err := m.assertSecureURL(resource); err != nil {
		return err
	}
	return m.store.Delete(ctx, resource)
}

func (m *Manager) GetToken(ctx context.Context, resourceURL string) (string, error) {
	resource, err := normalizeResourceURL(resourceURL)
	if err != nil {
		return "", err
	}
	if err := m.assertSecureURL(resource); err != nil {
		return "", err
	}
	record, err := m.store.Load(ctx, resource)
	if err != nil {
		return "", err
	}
	if record == nil {
		return "", nil
	}
	if record.ExpiresAt == 0 || time.Unix(record.ExpiresAt, 0).After(m.clock().Add(m.tokenSkew)) {
		return record.AccessToken, nil
	}
	refreshed, err := m.Refresh(ctx, resource)
	if err != nil {
		return "", err
	}
	return refreshed.AccessToken, nil
}

func (m *Manager) Refresh(ctx context.Context, resourceURL string) (*TokenRecord, error) {
	resource, err := normalizeResourceURL(resourceURL)
	if err != nil {
		return nil, err
	}
	if err := m.assertSecureURL(resource); err != nil {
		return nil, err
	}
	record, err := m.store.Load(ctx, resource)
	if err != nil {
		return nil, err
	}
	if record == nil || record.RefreshToken == "" {
		_ = m.store.Delete(ctx, resource)
		return nil, &OAuthError{Message: "no refresh token is available", Code: "interaction_required"}
	}
	metadata, err := m.Metadata(ctx, resource, MetadataOptions{})
	if err != nil {
		return nil, err
	}
	client, err := m.clientFromRecordOrStatic(record, metadata.AuthorizationServer, resource)
	if err != nil {
		return nil, err
	}
	if client == nil {
		_ = m.store.Delete(ctx, resource)
		return nil, &OAuthError{Message: "no OAuth client metadata is available", Code: "interaction_required"}
	}
	tokenResponse, err := m.postForm(ctx, metadata.AuthorizationServer.TokenEndpoint, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {record.RefreshToken},
		"client_id":     {client.ClientID},
		"resource":      {resource},
	}, client.ClientSecret)
	if err != nil {
		var oauthErr *OAuthError
		if errors.As(err, &oauthErr) && oauthErr.Code == "invalid_grant" {
			_ = m.store.Delete(ctx, resource)
			return nil, &OAuthError{Message: "refresh token is invalid or expired", Code: "invalid_grant", Status: oauthErr.Status}
		}
		return nil, err
	}
	if _, ok := tokenResponse["refresh_token"]; !ok {
		tokenResponse["refresh_token"] = record.RefreshToken
	}
	refreshed, err := m.tokenRecord(resource, metadata.AuthorizationServer, client, tokenResponse)
	if err != nil {
		return nil, err
	}
	if err := m.store.Save(ctx, refreshed); err != nil {
		return nil, err
	}
	return refreshed, nil
}
