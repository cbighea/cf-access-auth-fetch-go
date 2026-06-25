package cfaccess

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

func cacheDuration(header http.Header) time.Duration {
	cacheControl := header.Get("Cache-Control")
	for _, part := range strings.Split(cacheControl, ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.EqualFold(key, "max-age") {
			seconds, err := strconv.Atoi(value)
			if err == nil && seconds > 0 {
				return time.Duration(seconds) * time.Second
			}
		}
	}
	if expires := header.Get("Expires"); expires != "" {
		t, err := http.ParseTime(expires)
		if err == nil && time.Until(t) > 0 {
			return time.Until(t)
		}
	}
	return 0
}

func isMetadataFetchFailure(err error) bool {
	return err != nil && strings.Contains(err.Error(), "metadata request failed with HTTP")
}
