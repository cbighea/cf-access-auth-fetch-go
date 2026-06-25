package cfaccess

import (
	"net"
	"net/url"
	"strings"
)

func ProtectedResourceMetadataURL(resourceURL string) string {
	normalized, err := normalizeResourceURL(resourceURL)
	if err != nil {
		return resourceURL
	}
	parsed, err := url.Parse(normalized)
	if err != nil {
		return resourceURL
	}
	suffix := parsed.EscapedPath()
	if suffix == "/" {
		suffix = ""
	}
	parsed.Path = "/.well-known/oauth-protected-resource" + suffix
	parsed.RawPath = ""
	parsed.Fragment = ""
	return parsed.String()
}

func AuthorizationServerMetadataURL(issuer string) string {
	parsed, err := url.Parse(issuer)
	if err != nil {
		return issuer
	}
	suffix := strings.TrimRight(parsed.EscapedPath(), "/")
	parsed.Path = "/.well-known/oauth-authorization-server" + suffix
	parsed.RawPath = ""
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String()
}

func CloudflareAuthorizationServerMetadataURL(resourceURL string) string {
	normalized, err := normalizeResourceURL(resourceURL)
	if err != nil {
		return resourceURL
	}
	parsed, err := url.Parse(normalized)
	if err != nil {
		return resourceURL
	}
	parsed.Path = "/.well-known/oauth-authorization-server"
	parsed.RawPath = ""
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String()
}

func normalizeResourceURL(resourceURL string) (string, error) {
	parsed, err := url.Parse(resourceURL)
	if err != nil {
		return "", err
	}
	parsed.Fragment = ""
	return parsed.String(), nil
}

func resourceOrigin(resourceURL string) string {
	parsed, err := url.Parse(resourceURL)
	if err != nil {
		return resourceURL
	}
	return parsed.Scheme + "://" + parsed.Host
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
