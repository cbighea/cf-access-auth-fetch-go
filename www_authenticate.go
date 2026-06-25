package cfaccess

import (
	"strconv"
	"strings"
)

type AuthChallenge struct {
	Scheme string
	Params map[string]string
}

func ParseWWWAuthenticate(header string) []AuthChallenge {
	challenges := []AuthChallenge{}
	for _, raw := range splitChallenges(header) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		scheme, rest, _ := strings.Cut(raw, " ")
		challenges = append(challenges, AuthChallenge{
			Scheme: strings.ToLower(scheme),
			Params: parseAuthParams(rest),
		})
	}
	return challenges
}

func resourceMetadataURLFromChallenge(header string) string {
	for _, challenge := range ParseWWWAuthenticate(header) {
		if challenge.Scheme != "bearer" {
			continue
		}
		if value := challenge.Params["resource_metadata"]; value != "" {
			return value
		}
	}
	return ""
}

func splitChallenges(header string) []string {
	if header == "" {
		return nil
	}
	parts := []string{}
	start := 0
	quoted := false
	escaped := false
	for i, r := range header {
		if escaped {
			escaped = false
			continue
		}
		switch r {
		case '\\':
			escaped = true
		case '"':
			quoted = !quoted
		case ',':
			if !quoted && looksLikeChallengeStart(header[i+1:]) {
				parts = append(parts, strings.TrimSpace(header[start:i]))
				start = i + 1
			}
		}
	}
	parts = append(parts, strings.TrimSpace(header[start:]))
	return parts
}

func looksLikeChallengeStart(value string) bool {
	value = strings.TrimLeft(value, " \t")
	token, rest, ok := strings.Cut(value, " ")
	return ok && token != "" && !strings.Contains(token, "=") && strings.TrimSpace(rest) != ""
}

func parseAuthParams(value string) map[string]string {
	params := map[string]string{}
	for _, part := range splitAuthParamParts(value) {
		key, raw, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		raw = strings.TrimSpace(raw)
		if unquoted, err := strconv.Unquote(raw); err == nil {
			raw = unquoted
		}
		params[key] = raw
	}
	return params
}

func splitAuthParamParts(value string) []string {
	parts := []string{}
	start := 0
	quoted := false
	escaped := false
	for i, r := range value {
		if escaped {
			escaped = false
			continue
		}
		switch r {
		case '\\':
			escaped = true
		case '"':
			quoted = !quoted
		case ',':
			if !quoted {
				parts = append(parts, strings.TrimSpace(value[start:i]))
				start = i + 1
			}
		}
	}
	parts = append(parts, strings.TrimSpace(value[start:]))
	filtered := parts[:0]
	for _, part := range parts {
		if part != "" {
			filtered = append(filtered, part)
		}
	}
	return filtered
}
