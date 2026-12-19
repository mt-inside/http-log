package output

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/logrusorgru/aurora/v4"

	"github.com/mt-inside/http-log/pkg/codec"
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
	s := NewTtyStyler(aurora.New(aurora.WithColors(false)))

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

	s := NewTtyStyler(aurora.New(aurora.WithColors(false)))

	for _, test := range tests {
		url, _ := url.Parse(test.ip)
		res := s.Url(url)
		if res != test.op {
			t.Errorf("Wrong answer; want: %s, got: %s", test.op, res)
		}
	}
}

func TestTimesAreUTC(t *testing.T) {
	s := NewTtyStyler(aurora.New(aurora.WithColors(false)))
	// 08:00 in UTC-8 is 16:00Z
	tm := time.Date(2020, 1, 2, 8, 0, 0, 0, time.FixedZone("PST", -8*60*60))

	if got, want := s.Timestamp(tm, TimestampAbsolute, nil), "16:00:00Z "; got != want {
		t.Errorf("Timestamp: got %q, want %q", got, want)
	}
	if got, want := s.TimeOkExpired(tm, true), "2020-01-02 16:00:00Z"; got != want {
		t.Errorf("TimeOkExpired: got %q, want %q", got, want)
	}
}

func TestTimestampRelative(t *testing.T) {
	s := NewTtyStyler(aurora.New(aurora.WithColors(false)))
	start := time.Date(2020, 1, 2, 8, 0, 0, 0, time.UTC)

	tests := []struct {
		d    time.Duration
		want string
	}{
		{0, "0.000000 "},
		{1 * time.Microsecond, "0.000001 "},
		{1499 * time.Nanosecond, "0.000001 "}, // rounded to 1µs
		{1500 * time.Nanosecond, "0.000002 "},
		{2968333 * time.Nanosecond, "0.002968 "},
		{992371977 * time.Nanosecond, "0.992372 "},
		{12*time.Second + 345678*time.Microsecond, "12.345678 "},
	}
	for _, tc := range tests {
		if got := s.Timestamp(start.Add(tc.d), TimestampRelative, &start); got != tc.want {
			t.Errorf("%v: got %q, want %q", tc.d, got, tc.want)
		}
	}
}

func TestPublicKeyInfo(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mlKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	xKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		key  crypto.PublicKey
		want string
	}{
		{&rsaKey.PublicKey, "RSA:2048"},
		{&ecKey.PublicKey, "ECDSA:P-384"},
		{edPub, "Ed25519"},
		{mlKey.PublicKey(), "ML-DSA:65"},
		{xKey.PublicKey(), "ECDH:X25519"},
		{&codec.DSAPublicKey{P: new(big.Int).Lsh(big.NewInt(1), 1023)}, "DSA:1024"},
		{"not a key", "<unknown public key type>"},
	}
	for _, tc := range tests {
		if got := PublicKeyInfo(tc.key); got != tc.want {
			t.Errorf("%T: got %q, want %q", tc.key, got, tc.want)
		}
	}
}

func TestVerifiedClientCertChain(t *testing.T) {
	newCert := func(cn string, parent *x509.Certificate, parentKey crypto.Signer) (*x509.Certificate, crypto.Signer) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		}
		if parent == nil { // self-signed CA
			tmpl.IsCA, tmpl.BasicConstraintsValid, tmpl.KeyUsage = true, true, x509.KeyUsageCertSign
			parent, parentKey = tmpl, key
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), parentKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, key
	}
	ca, caKey := newCert("ca", nil, nil)
	otherCA, _ := newCert("other ca", nil, nil)
	client, _ := newCert("client", ca, caKey)

	s := NewTtyStyler(aurora.New(aurora.WithColors(false)))

	tests := []struct {
		desc string
		ca   *x509.Certificate
		want []string
	}{
		{"no CA", nil, []string{"not verifying", "CN=client"}},
		{"issuing CA", ca, []string{"Validating against: ", "CN=ca", "Cert valid? yes"}},
		{"other CA", otherCA, []string{"Validating against: ", "CN=other ca", "Cert valid? no"}},
	}
	for _, test := range tests {
		got := s.VerifiedClientCertChain([]*x509.Certificate{client}, test.ca, true)
		for _, want := range test.want {
			if !strings.Contains(got, want) {
				t.Errorf("%s: output lacks %q:\n%s", test.desc, want, got)
			}
		}
	}
}
