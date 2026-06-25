package cfaccess

import (
	"context"
	"net/http"
	"sync"
	"time"
)

type ClientMetadata struct {
	ClientID              string         `json:"client_id"`
	ClientSecret          string         `json:"client_secret,omitempty"`
	ClientIDIssuedAt      int64          `json:"client_id_issued_at,omitempty"`
	ClientSecretExpiresAt int64          `json:"client_secret_expires_at,omitempty"`
	RedirectURIs          []string       `json:"redirect_uris,omitempty"`
	RegisteredAt          int64          `json:"registered_at,omitempty"`
	Raw                   map[string]any `json:"raw,omitempty"`
}

type TokenRecord struct {
	ResourceURL               string          `json:"resource_url"`
	AccessToken               string          `json:"access_token"`
	RefreshToken              string          `json:"refresh_token,omitempty"`
	TokenType                 string          `json:"token_type"`
	ExpiresAt                 int64           `json:"expires_at,omitempty"`
	Scope                     string          `json:"scope,omitempty"`
	Issuer                    string          `json:"issuer"`
	Client                    *ClientMetadata `json:"client,omitempty"`
	DynamicClientRegisteredAt int64           `json:"dynamic_client_registered_at,omitempty"`
	Raw                       map[string]any  `json:"raw,omitempty"`
}

type TokenStore interface {
	Load(ctx context.Context, resourceURL string) (*TokenRecord, error)
	Save(ctx context.Context, record *TokenRecord) error
	Delete(ctx context.Context, resourceURL string) error
}

type ResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers,omitempty"`
	BearerMethodsSupported []string `json:"bearer_methods_supported,omitempty"`
	ScopesSupported        []string `json:"scopes_supported,omitempty"`
}

type AuthorizationServerMetadata struct {
	Issuer                        string   `json:"issuer"`
	AuthorizationEndpoint         string   `json:"authorization_endpoint"`
	TokenEndpoint                 string   `json:"token_endpoint"`
	RegistrationEndpoint          string   `json:"registration_endpoint,omitempty"`
	CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported,omitempty"`
	GrantTypesSupported           []string `json:"grant_types_supported,omitempty"`
	ResponseTypesSupported        []string `json:"response_types_supported,omitempty"`
}

type ResolvedMetadata struct {
	Resource            ResourceMetadata
	AuthorizationServer AuthorizationServerMetadata
}

type StaticClient struct {
	ClientID     string
	ClientSecret string
}

type Options struct {
	Store                     TokenStore
	HTTPClient                *http.Client
	TokenSkew                 time.Duration
	AllowInsecureHTTP         bool
	StaticClient              *StaticClient
	StaticClientProvider      func(issuer, resourceURL string) (*StaticClient, error)
	OpenBrowser               func(ctx context.Context, url string) error
	AuthorizationCodeProvider func(ctx context.Context, authorizationURL, redirectURI string) (string, error)
	DefaultScopes             []string
	ClientName                string
	Clock                     func() time.Time
}

type LoginOptions struct {
	Scopes          []string
	RedirectURI     string
	WWWAuthenticate string
}

type Manager struct {
	store                     TokenStore
	httpClient                *http.Client
	tokenSkew                 time.Duration
	allowInsecureHTTP         bool
	staticClient              *StaticClient
	staticClientProvider      func(issuer, resourceURL string) (*StaticClient, error)
	openBrowser               func(ctx context.Context, url string) error
	authorizationCodeProvider func(ctx context.Context, authorizationURL, redirectURI string) (string, error)
	defaultScopes             []string
	clientName                string
	clock                     func() time.Time
	cacheMu                   sync.Mutex
	resourceCache             map[string]cachedResourceMetadata
	serverCache               map[string]cachedAuthorizationServerMetadata
}

type cachedResourceMetadata struct {
	value     ResourceMetadata
	expiresAt time.Time
}

type cachedAuthorizationServerMetadata struct {
	value     AuthorizationServerMetadata
	expiresAt time.Time
}

type MetadataOptions struct {
	WWWAuthenticate string
}
