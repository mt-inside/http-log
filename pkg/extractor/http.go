package extractor

import (
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/mt-inside/http-log/pkg/state"
)

func HttpRequest(r *http.Request, srvData *state.DaemonData, d *state.RequestData) {
	d.HttpRequestTime = time.Now()
	d.HttpProtocolVersion = fmt.Sprintf("%d.%d", r.ProtoMajor, r.ProtoMinor)
	d.HttpMethod = r.Method

	// Store the unescaped (ie no %XX) values, so they can just be used when rendering them as strings
	d.HttpPath = r.URL.Path // Store the unescaped (ie no %XX) path. FYI EscapedPath is garenteed-valid encoding of the Path, preferred over RawPath which is user-supplied and might not be a valid code
	// Have to manually ask for this to be unescaped. If it's invalid, show it as-is
	if q, err := url.QueryUnescape(r.URL.RawQuery); err == nil {
		d.HttpQuery = q
	} else {
		d.HttpQuery = r.URL.RawQuery
	}
	// Parse from the escaped version, else escaped &s and =s would be taken as separators. Keep what parses, even if some doesn't
	d.HttpQueryValues, _ = url.ParseQuery(r.URL.RawQuery)
	d.HttpFragment = r.URL.Fragment // Ditto EscapedFragment

	d.HttpHeaders = r.Header.Clone() // Copy, because the action handler can modify them (eg passthrough adds X-Forwarded-For)
	d.HttpHost = r.Host
	d.HttpUserAgent = r.Header.Get("User-Agent")

	// Build a map (so that we don't have to call Cookies() later, and for faster lookups than that).
	// I don't believe cookie names can be duplicated
	for _, c := range r.Cookies() {
		d.HttpCookies[c.Name] = c
	}

	d.HttpContentLength = r.ContentLength
	d.HttpContentType = r.Header.Get("Content-Type")
}
