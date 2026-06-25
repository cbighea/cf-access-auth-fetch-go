package cfaccess

import "errors"

var (
	ErrInteractionRequired = errors.New("interaction required")
	ErrMetadata            = errors.New("metadata error")
)

type OAuthError struct {
	Message string
	Code    string
	Status  int
}

func (e *OAuthError) Error() string {
	if e.Code != "" {
		return e.Message + ": " + e.Code
	}
	return e.Message
}

func (e *OAuthError) Is(target error) bool {
	return target == ErrInteractionRequired && (e.Code == "interaction_required" || e.Code == "invalid_grant")
}
