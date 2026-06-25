package cfaccess

import (
	"encoding/json"
	"strings"
)

func cloneToken(record *TokenRecord) *TokenRecord {
	data, _ := json.Marshal(record)
	var clone TokenRecord
	_ = json.Unmarshal(data, &clone)
	return &clone
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if strings.EqualFold(value, target) {
			return true
		}
	}
	return false
}

func stringValue(value any) string {
	text, _ := value.(string)
	return text
}

func int64Value(value any) int64 {
	switch typed := value.(type) {
	case int64:
		return typed
	case int:
		return int64(typed)
	case float64:
		return int64(typed)
	default:
		return 0
	}
}

func stringSlice(value any, fallback []string) []string {
	values, ok := value.([]any)
	if !ok {
		return fallback
	}
	result := make([]string, 0, len(values))
	for _, item := range values {
		if text := stringValue(item); text != "" {
			result = append(result, text)
		}
	}
	if len(result) == 0 {
		return fallback
	}
	return result
}

func defaultString(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
