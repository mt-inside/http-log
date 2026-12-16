package output

import (
	"net/url"
	"testing"
	"time"

	"github.com/logrusorgru/aurora/v3"
)

func TestUrlPath(t *testing.T) {
	tests := []struct {
		ip string
		op string
	}{
		{"https://example.com", "/"},
		{"https://example.com/", "/"},
		{"https://example.com/foo/bar", "/foo/bar"},
		{"https://example.com/foo/bar/", "/foo/bar/"},
		{"https://example.com/foo/bar?lol", "/foo/bar?lol"},
		{"https://example.com/foo/bar/?lol", "/foo/bar/?lol"},
		{"https://example.com/?lol", "/?lol"},
		{"https://example.com?lol", "/?lol"},
		{"https://example.com/foo/bar?lol=rofl", "/foo/bar?lol=rofl"},
		{"https://example.com/foo/bar?lol=rofl#one", "/foo/bar?lol=rofl#one"},
		{"https://example.com/foo/bar#one", "/foo/bar#one"},
		{"https://example.com/#one", "/#one"},
		{"https://example.com#one", "/#one"},
	}

	// Give this a no-color aurora that won't add any escape codes; we're just testing string construction, not colorization
	s := NewTtyStyler(aurora.NewAurora(false))

	for _, test := range tests {
		url, _ := url.Parse(test.ip)
		res := s.UrlPath(url)
		if res != test.op {
			t.Errorf("Wrong answer; want: %s, got: %s", test.op, res)
		}
	}
}

func TestUrl(t *testing.T) {
	tests := []struct {
		ip string
		op string
	}{
		{"https://example.com", "https://example.com/"},
		{"https://example.com:8443/foo?lol#one", "https://example.com:8443/foo?lol#one"},
		{"https://bob@example.com/", "https://bob@example.com/"},
		{"https://bob:secret@example.com/", "https://bob:xxxxx@example.com/"},
		{"mailto:bob@example.com", "mailto:bob@example.com"},
		{"/relative/path", "/relative/path"},
	}

	s := NewTtyStyler(aurora.NewAurora(false))

	for _, test := range tests {
		url, _ := url.Parse(test.ip)
		res := s.Url(url)
		if res != test.op {
			t.Errorf("Wrong answer; want: %s, got: %s", test.op, res)
		}
	}
}

func TestTimesAreUTC(t *testing.T) {
	s := NewTtyStyler(aurora.NewAurora(false))
	// 08:00 in UTC-8 is 16:00Z
	tm := time.Date(2020, 1, 2, 8, 0, 0, 0, time.FixedZone("PST", -8*60*60))

	if got, want := s.Timestamp(tm, TimestampAbsolute, nil), "16:00:00Z "; got != want {
		t.Errorf("Timestamp: got %q, want %q", got, want)
	}
	if got, want := s.TimeOkExpired(tm, true), "2020-01-02 16:00:00Z"; got != want {
		t.Errorf("TimeOkExpired: got %q, want %q", got, want)
	}
}
