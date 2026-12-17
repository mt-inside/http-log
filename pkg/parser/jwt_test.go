package parser

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func newRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func newECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func newMLDSAKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func sign(t *testing.T, method jwt.SigningMethod, key any, nbf, exp time.Time) string {
	t.Helper()
	str, err := jwt.NewWithClaims(method, jwt.MapClaims{
		"sub": "test-user",
		"nbf": nbf.Unix(),
		"exp": exp.Unix(),
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return str
}

func TestJWTString(t *testing.T) {
	signer := newRSAKey(t)
	other := newRSAKey(t)
	ecSigner := newECKey(t)
	mldsaSigner := newMLDSAKey(t)

	now := time.Now()
	past, future := now.Add(-time.Hour), now.Add(time.Hour)

	valid := sign(t, jwt.SigningMethodRS256, signer, past, future)
	expired := sign(t, jwt.SigningMethodRS256, signer, past.Add(-time.Hour), past)
	notYetValid := sign(t, jwt.SigningMethodRS256, signer, future, future.Add(time.Hour))
	otherSigner := sign(t, jwt.SigningMethodRS256, other, past, future)
	ecSigned := sign(t, jwt.SigningMethodES256, ecSigner, past, future)
	mldsaSigned := sign(t, jwt.GetSigningMethod("ML-DSA-44"), mldsaSigner, past, future) // By name, to check registration
	unsigned := sign(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, past, future)

	tests := []struct {
		name    string
		token   string
		key     crypto.PublicKey
		isJWT   bool
		wantErr error // nil means no error expected
	}{
		// No key: only the claims are checked
		{"no key, valid", valid, nil, true, nil},
		{"no key, expired", expired, nil, true, jwt.ErrTokenExpired},
		{"no key, not yet valid", notYetValid, nil, true, jwt.ErrTokenNotValidYet},
		{"no key, signed by another key", otherSigner, nil, true, nil},
		{"no key, alg none", unsigned, nil, true, nil},

		// Key: the signature is checked too
		{"key, valid", valid, &signer.PublicKey, true, nil},
		{"key, valid, ecdsa", ecSigned, &ecSigner.PublicKey, true, nil},
		{"key, valid, mldsa", mldsaSigned, mldsaSigner.PublicKey(), true, nil},
		{"key, mldsa signed by another key", mldsaSigned, newMLDSAKey(t).PublicKey(), true, jwt.ErrTokenSignatureInvalid},
		{"key, mldsa signed, key of another type", mldsaSigned, &signer.PublicKey, true, jwt.ErrTokenSignatureInvalid},
		{"key, expired", expired, &signer.PublicKey, true, jwt.ErrTokenExpired},
		{"key, not yet valid", notYetValid, &signer.PublicKey, true, jwt.ErrTokenNotValidYet},
		{"key, signed by another key", otherSigner, &signer.PublicKey, true, jwt.ErrTokenSignatureInvalid},
		{"key, key of another type", ecSigned, &signer.PublicKey, true, jwt.ErrTokenSignatureInvalid},
		{"key, alg none", unsigned, &signer.PublicKey, true, jwt.ErrTokenSignatureInvalid},

		// Not JWTs
		{"no key, empty", "", nil, false, jwt.ErrTokenMalformed},
		{"no key, opaque token", "ya29.not-a-jwt", nil, false, jwt.ErrTokenMalformed},
		{"no key, three parts but not base64 JSON", "foo.bar.baz", nil, false, jwt.ErrTokenMalformed},
		{"key, opaque token", "ya29.not-a-jwt", &signer.PublicKey, false, jwt.ErrTokenMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			token, err := JWTString(tc.token, tc.key)

			if got := token != nil; got != tc.isJWT {
				t.Errorf("got token? %v, want %v", got, tc.isJWT)
			}
			switch {
			case tc.wantErr == nil && err != nil:
				t.Errorf("got error %v, want none", err)
			case tc.wantErr != nil && !errors.Is(err, tc.wantErr):
				t.Errorf("got error %v, want %v", err, tc.wantErr)
			}

			if token != nil {
				if sub, _ := token.Claims.GetSubject(); sub != "test-user" {
					t.Errorf("got sub %q, want %q", sub, "test-user")
				}
			}
		})
	}
}

func TestJWTFromRequest(t *testing.T) {
	signer := newRSAKey(t)
	now := time.Now()
	valid := sign(t, jwt.SigningMethodRS256, signer, now.Add(-time.Hour), now.Add(time.Hour))

	tests := []struct {
		name   string
		header string // Authorization header; empty means none
		key    crypto.PublicKey
		isJWT  bool
		valid  bool
	}{
		{"no header", "", nil, false, false},
		{"basic auth", "Basic dXNlcjpwYXNz", nil, false, false},
		{"opaque bearer token", "Bearer ya29.not-a-jwt", nil, false, false},
		{"JWT, no key", "Bearer " + valid, nil, true, true},
		{"JWT, right key", "Bearer " + valid, &signer.PublicKey, true, true},
		{"JWT, wrong key", "Bearer " + valid, &newRSAKey(t).PublicKey, true, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.header != "" {
				r.Header.Set("Authorization", tc.header)
			}

			token, err := JWT(context.Background(), r, tc.key)

			if got := token != nil; got != tc.isJWT {
				t.Errorf("got token? %v, want %v", got, tc.isJWT)
			}
			if tc.isJWT && (err == nil) != tc.valid {
				t.Errorf("got error %v, want valid? %v", err, tc.valid)
			}
		})
	}
}
