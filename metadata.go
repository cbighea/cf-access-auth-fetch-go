package cfaccess

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

func (m *Manager) Metadata(ctx context.Context, resourceURL string, options MetadataOptions) (ResolvedMetadata, error) {
	resource, err := normalizeResourceURL(resourceURL)
	if err != nil {
		return ResolvedMetadata{}, err
	}
	if err := m.assertSecureURL(resource); err != nil {
		return ResolvedMetadata{}, err
	}
	if metadataURL := resourceMetadataURLFromChallenge(options.WWWAuthenticate); metadataURL != "" {
		if err := m.assertSecureURL(metadataURL); err != nil {
			return ResolvedMetadata{}, err
		}
		resourceMetadata, err := m.fetchResourceMetadata(ctx, metadataURL, resource)
		if err != nil {
			return ResolvedMetadata{}, err
		}
		serverMetadata, err := m.authorizationServerForResource(ctx, resourceMetadata, resource)
		if err != nil {
			return ResolvedMetadata{}, err
		}
		return ResolvedMetadata{Resource: resourceMetadata, AuthorizationServer: serverMetadata}, nil
	}

	resourceMetadata, err := m.fetchResourceMetadata(ctx, ProtectedResourceMetadataURL(resource), resource)
	if err == nil {
		serverMetadata, err := m.authorizationServerForResource(ctx, resourceMetadata, resource)
		if err != nil {
			return ResolvedMetadata{}, err
		}
		return ResolvedMetadata{Resource: resourceMetadata, AuthorizationServer: serverMetadata}, nil
	}
	if !isMetadataFetchFailure(err) {
		return ResolvedMetadata{}, err
	}

	serverMetadata, err := m.fetchAuthorizationServerMetadata(ctx, CloudflareAuthorizationServerMetadataURL(resource), resourceOrigin(resource))
	if err != nil {
		return ResolvedMetadata{}, err
	}
	return ResolvedMetadata{
		Resource: ResourceMetadata{
			Resource:             resource,
			AuthorizationServers: []string{serverMetadata.Issuer},
		},
		AuthorizationServer: serverMetadata,
	}, nil
}

func (m *Manager) authorizationServerForResource(ctx context.Context, metadata ResourceMetadata, resourceURL string) (AuthorizationServerMetadata, error) {
	if len(metadata.AuthorizationServers) == 0 {
		return m.fetchAuthorizationServerMetadata(ctx, CloudflareAuthorizationServerMetadataURL(resourceURL), resourceOrigin(resourceURL))
	}
	issuer := metadata.AuthorizationServers[0]
	if err := m.assertIssuerURL(issuer); err != nil {
		return AuthorizationServerMetadata{}, err
	}
	return m.fetchAuthorizationServerMetadata(ctx, AuthorizationServerMetadataURL(issuer), issuer)
}

func (m *Manager) fetchResourceMetadata(ctx context.Context, metadataURL, resourceURL string) (ResourceMetadata, error) {
	metadata, err := m.fetchJSONResource(ctx, metadataURL)
	if err != nil {
		return ResourceMetadata{}, err
	}
	if metadata.Resource == "" {
		return ResourceMetadata{}, fmt.Errorf("%w: protected resource metadata is missing resource", ErrMetadata)
	}
	if metadata.Resource != resourceURL {
		return ResourceMetadata{}, fmt.Errorf("%w: protected resource metadata resource mismatch: expected %s", ErrMetadata, resourceURL)
	}
	if len(metadata.BearerMethodsSupported) > 0 && !contains(metadata.BearerMethodsSupported, "header") {
		return ResourceMetadata{}, fmt.Errorf("%w: protected resource does not support bearer tokens in the Authorization header", ErrMetadata)
	}
	return metadata, nil
}

func (m *Manager) fetchAuthorizationServerMetadata(ctx context.Context, metadataURL, expectedIssuer string) (AuthorizationServerMetadata, error) {
	metadata, err := m.fetchJSONServer(ctx, metadataURL)
	if err != nil {
		return AuthorizationServerMetadata{}, err
	}
	if metadata.Issuer == "" {
		return AuthorizationServerMetadata{}, fmt.Errorf("%w: authorization server metadata is missing issuer", ErrMetadata)
	}
	if err := m.assertIssuerURL(metadata.Issuer); err != nil {
		return AuthorizationServerMetadata{}, err
	}
	if metadata.Issuer != expectedIssuer {
		return AuthorizationServerMetadata{}, fmt.Errorf("%w: authorization server metadata issuer mismatch: expected %s", ErrMetadata, expectedIssuer)
	}
	if metadata.AuthorizationEndpoint == "" {
		return AuthorizationServerMetadata{}, fmt.Errorf("%w: authorization server metadata is missing authorization_endpoint", ErrMetadata)
	}
	if metadata.TokenEndpoint == "" {
		return AuthorizationServerMetadata{}, fmt.Errorf("%w: authorization server metadata is missing token_endpoint", ErrMetadata)
	}
	if err := m.assertEndpointURL(metadata.AuthorizationEndpoint, "authorization_endpoint"); err != nil {
		return AuthorizationServerMetadata{}, err
	}
	if err := m.assertEndpointURL(metadata.TokenEndpoint, "token_endpoint"); err != nil {
		return AuthorizationServerMetadata{}, err
	}
	if metadata.RegistrationEndpoint != "" {
		if err := m.assertEndpointURL(metadata.RegistrationEndpoint, "registration_endpoint"); err != nil {
			return AuthorizationServerMetadata{}, err
		}
	}
	if len(metadata.CodeChallengeMethodsSupported) > 0 && !contains(metadata.CodeChallengeMethodsSupported, "S256") {
		return AuthorizationServerMetadata{}, fmt.Errorf("%w: authorization server does not advertise PKCE S256 support", ErrMetadata)
	}
	return metadata, nil
}

func (m *Manager) fetchJSONResource(ctx context.Context, metadataURL string) (ResourceMetadata, error) {
	if err := m.assertSecureURL(metadataURL); err != nil {
		return ResourceMetadata{}, err
	}
	now := m.clock()
	m.cacheMu.Lock()
	cached := m.resourceCache[metadataURL]
	if !cached.expiresAt.IsZero() && cached.expiresAt.After(now) {
		m.cacheMu.Unlock()
		return cached.value, nil
	}
	m.cacheMu.Unlock()

	var metadata ResourceMetadata
	expiresAt, err := m.getJSON(ctx, metadataURL, &metadata)
	if err != nil {
		return ResourceMetadata{}, err
	}
	m.cacheMu.Lock()
	m.resourceCache[metadataURL] = cachedResourceMetadata{value: metadata, expiresAt: expiresAt}
	m.cacheMu.Unlock()
	return metadata, nil
}

func (m *Manager) fetchJSONServer(ctx context.Context, metadataURL string) (AuthorizationServerMetadata, error) {
	if err := m.assertSecureURL(metadataURL); err != nil {
		return AuthorizationServerMetadata{}, err
	}
	now := m.clock()
	m.cacheMu.Lock()
	cached := m.serverCache[metadataURL]
	if !cached.expiresAt.IsZero() && cached.expiresAt.After(now) {
		m.cacheMu.Unlock()
		return cached.value, nil
	}
	m.cacheMu.Unlock()

	var metadata AuthorizationServerMetadata
	expiresAt, err := m.getJSON(ctx, metadataURL, &metadata)
	if err != nil {
		return AuthorizationServerMetadata{}, err
	}
	m.cacheMu.Lock()
	m.serverCache[metadataURL] = cachedAuthorizationServerMetadata{value: metadata, expiresAt: expiresAt}
	m.cacheMu.Unlock()
	return metadata, nil
}

func (m *Manager) getJSON(ctx context.Context, target string, out any) (time.Time, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return time.Time{}, err
	}
	request.Header.Set("Accept", "application/json")
	response, err := m.httpClient.Do(request)
	if err != nil {
		return time.Time{}, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return time.Time{}, fmt.Errorf("%w: metadata request failed with HTTP %d", ErrMetadata, response.StatusCode)
	}
	if err := json.NewDecoder(response.Body).Decode(out); err != nil {
		return time.Time{}, err
	}
	return m.clock().Add(cacheDuration(response.Header)), nil
}

func (m *Manager) assertSecureURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if parsed.Scheme == "https" && parsed.Host != "" {
		return nil
	}
	if m.allowInsecureHTTP && parsed.Scheme == "http" && parsed.Host != "" && isLoopbackHost(parsed.Hostname()) {
		return nil
	}
	return fmt.Errorf("%w: HTTPS is required for %s", ErrMetadata, parsed.Host)
}

func (m *Manager) assertIssuerURL(raw string) error {
	if err := m.assertSecureURL(raw); err != nil {
		return err
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("%w: authorization server issuer must not include query or fragment", ErrMetadata)
	}
	return nil
}

func (m *Manager) assertEndpointURL(raw, fieldName string) error {
	if err := m.assertSecureURL(raw); err != nil {
		return err
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if parsed.Fragment != "" {
		return fmt.Errorf("%w: authorization server metadata %s must not include a fragment", ErrMetadata, fieldName)
	}
	return nil
}
