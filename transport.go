package cfaccess

import (
	"errors"
	"io"
	"net/http"
)

type Transport struct {
	Base    http.RoundTripper
	Manager *Manager
}

func (t *Transport) RoundTrip(request *http.Request) (*http.Response, error) {
	if t.Manager == nil {
		return nil, errors.New("cfaccess: Transport.Manager is nil")
	}
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	resource := request.URL.String()
	token, err := t.Manager.GetToken(request.Context(), resource)
	if err != nil && !errors.Is(err, ErrInteractionRequired) {
		return nil, err
	}
	first, err := cloneRequestForRetry(request, token)
	if err != nil {
		return nil, err
	}
	response, err := base.RoundTrip(first)
	if err != nil || response.StatusCode != http.StatusUnauthorized {
		return response, err
	}
	wwwAuthenticate := response.Header.Get("WWW-Authenticate")
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if token != "" {
		if _, err := t.Manager.Refresh(request.Context(), resource); err != nil {
			return nil, err
		}
	} else {
		if _, err := t.Manager.Login(request.Context(), resource, LoginOptions{WWWAuthenticate: wwwAuthenticate}); err != nil {
			return nil, err
		}
	}
	token, err = t.Manager.GetToken(request.Context(), resource)
	if err != nil {
		return nil, err
	}
	second, err := cloneRequestForRetry(request, token)
	if err != nil {
		return nil, err
	}
	return base.RoundTrip(second)
}

func cloneRequestForRetry(request *http.Request, token string) (*http.Request, error) {
	clone := request.Clone(request.Context())
	if request.Body != nil && request.Body != http.NoBody {
		if request.GetBody == nil {
			return nil, errors.New("cfaccess: request body is not replayable")
		}
		body, err := request.GetBody()
		if err != nil {
			return nil, err
		}
		clone.Body = body
	}
	if token != "" {
		clone.Header = request.Header.Clone()
		clone.Header.Set("Authorization", "Bearer "+token)
	}
	return clone, nil
}
