package codec

import (
	"net/http"
	"strings"
)

func HeaderRepeatedOrCommaSeparated(headers http.Header, key string) []string {
	hs := headers[http.CanonicalHeaderKey(key)]
	if len(hs) == 1 {
		hs = strings.Split(hs[0], ",") // works fine if string doesn't contain ','
	}
	for i := range hs {
		hs[i] = strings.TrimSpace(hs[i])
	}
	return hs
}

// HeaderFromMap finds a header in eg a Lambda event, whose header names aren't canonicalised: API Gateway's REST payload keeps the client's case, and its HTTP API (v2) payload lowercases them.
func HeaderFromMap(headers map[string]any, key string) string {
	for k, v := range headers {
		if strings.EqualFold(k, key) {
			s, _ := v.(string)
			return s
		}
	}
	return ""
}
