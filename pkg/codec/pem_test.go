package codec

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// fixtureBlock is the first PEM block of type typ in a fixture
func fixtureBlock(t *testing.T, name, typ string) []byte {
	t.Helper()
	for rest := fixture(t, name); ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			t.Fatalf("%s: no %s block", name, typ)
		}
		if block.Type == typ {
			return block.Bytes
		}
	}
}

func TestParseParameters(t *testing.T) {
	ec := []struct {
		file string
		want ECParameters
	}{
		{"ec-params-and-key.pem", ECParameters{Curve: "P-256"}},
		{"ec-params-secp256k1.pem", ECParameters{Curve: "secp256k1"}},
		{"ec-params-explicit.pem", ECParameters{Curve: "P-256", Explicit: true, FieldBits: 256}},
	}
	for _, test := range ec {
		got, err := ParseECParameters(fixtureBlock(t, test.file, "EC PARAMETERS"))
		if err != nil || !reflect.DeepEqual(*got, test.want) {
			t.Errorf("%s: want %+v, got %+v, %v", test.file, test.want, got, err)
		}
	}

	domain := []struct {
		file, typ     string
		parse         func([]byte) (*DomainParameters, error)
		wantAlgorithm string
		wantP, wantQ  int // Bits; 0 means no Q
	}{
		{"dh-params-ffdhe2048.pem", "DH PARAMETERS", ParseDHParameters, "DH", 2048, 0},
		{"dh-params-512.pem", "DH PARAMETERS", ParseDHParameters, "DH", 512, 0},
		{"dh-params-x942.pem", "X9.42 DH PARAMETERS", ParseX942DHParameters, "DH:X9.42", 2048, 256},
		{"dsa-params.pem", "DSA PARAMETERS", ParseDSAParameters, "DSA", 1024, 224},
	}
	for _, test := range domain {
		got, err := test.parse(fixtureBlock(t, test.file, test.typ))
		if err != nil {
			t.Errorf("%s: %v", test.file, err)
			continue
		}
		gotQ := 0
		if got.Q != nil {
			gotQ = got.Q.BitLen()
		}
		if got.Algorithm != test.wantAlgorithm || got.P.BitLen() != test.wantP || gotQ != test.wantQ {
			t.Errorf("%s: want %s, %d, %d; got %s, %d, %d", test.file, test.wantAlgorithm, test.wantP, test.wantQ, got.Algorithm, got.P.BitLen(), gotQ)
		}
	}
}

func TestParseParametersErrors(t *testing.T) {
	tests := []struct {
		desc    string
		parse   func([]byte) (any, error)
		input   []byte
		wantErr string
	}{
		{"EC, malformed", func(b []byte) (any, error) { return ParseECParameters(b) }, []byte{0}, "syntax error"},
		{"DH, malformed", func(b []byte) (any, error) { return ParseDHParameters(b) }, []byte{0}, "syntax error"},
		{"DH, negative", func(b []byte) (any, error) { return ParseDHParameters(b) }, []byte{0x30, 0x06, 0x02, 0x01, 0xff, 0x02, 0x01, 0x02}, "aren't positive"},
		{"X9.42 DH, malformed", func(b []byte) (any, error) { return ParseX942DHParameters(b) }, []byte{0}, "syntax error"},
		{"DSA, too few", func(b []byte) (any, error) { return ParseDSAParameters(b) }, []byte{0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x02}, "truncated"},
	}
	for _, test := range tests {
		if got, err := test.parse(test.input); err == nil || !strings.Contains(err.Error(), test.wantErr) {
			t.Errorf("%s: want error containing %q, got %+v, %v", test.desc, test.wantErr, got, err)
		}
	}
}

func TestParseTrustedCertificate(t *testing.T) {
	tests := []struct {
		desc  string
		input []byte
		want  *TrustSettings
	}{
		{"with trust settings", fixtureBlock(t, "trusted-certificate.pem", "TRUSTED CERTIFICATE"), &TrustSettings{Trusted: []string{"serverAuth", "clientAuth"}, Rejected: []string{"emailProtection"}, Alias: "My CA"}},
		{"without", fixtureBlock(t, "ca.pem", "CERTIFICATE"), nil},
	}
	for _, test := range tests {
		cert, trust, err := ParseTrustedCertificate(test.input)
		if err != nil {
			t.Errorf("%s: %v", test.desc, err)
			continue
		}
		if cert.Subject.CommonName != "Test CA" {
			t.Errorf("%s: want CN Test CA, got %s", test.desc, cert.Subject)
		}
		if !reflect.DeepEqual(trust, test.want) {
			t.Errorf("%s: want %+v, got %+v", test.desc, test.want, trust)
		}
	}

	ca := fixtureBlock(t, "ca.pem", "CERTIFICATE")
	errTests := []struct {
		desc    string
		input   []byte
		wantErr string
	}{
		{"malformed", []byte{0}, "syntax error"},
		{"malformed certificate", []byte{0x30, 0x00}, "x509"},
		{"malformed trust settings", append(append([]byte{}, ca...), 0x04, 0x00), "invalid trust settings"},
	}
	for _, test := range errTests {
		if _, _, err := ParseTrustedCertificate(test.input); err == nil || !strings.Contains(err.Error(), test.wantErr) {
			t.Errorf("%s: want error containing %q, got %v", test.desc, test.wantErr, err)
		}
	}
}

func TestCRLIssuer(t *testing.T) {
	crl := must(x509.ParseRevocationList(fixtureBlock(t, "crl.pem", "X509 CRL")))
	ca := must(x509.ParseCertificate(fixtureBlock(t, "ca.pem", "CERTIFICATE")))
	leaf := must(x509.ParseCertificate(fixtureBlock(t, "leaf.pem", "CERTIFICATE")))
	// Same name as the CA, different key
	key := newKey(t)
	impostorTmpl := template("", 1)
	impostorTmpl.RawSubject = ca.RawSubject
	impostor := must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, impostorTmpl, impostorTmpl, &key.PublicKey, key))))

	tests := []struct {
		desc    string
		certs   []*x509.Certificate
		want    *x509.Certificate
		wantErr bool
	}{
		{"issuer present", []*x509.Certificate{leaf, ca}, ca, false},
		{"issuer after an impostor", []*x509.Certificate{impostor, ca}, ca, false},
		{"only an impostor", []*x509.Certificate{leaf, impostor}, impostor, true},
		{"issuer absent", []*x509.Certificate{leaf}, nil, false},
	}
	for _, test := range tests {
		got, err := CRLIssuer(crl, test.certs)
		if got != test.want || (err != nil) != test.wantErr {
			t.Errorf("%s: want %v, error %t; got %v, %v", test.desc, test.want, test.wantErr, got, err)
		}
	}
}

func TestParsePKCS7(t *testing.T) {
	type want struct {
		contentType, encapType string
		signedData, detached   bool
		certs, crls, signers   int
	}
	tests := []struct {
		file, typ string
		want      want
	}{
		{"pkcs7.pem", "PKCS7", want{"signed data", "data", true, true, 2, 1, 0}},
		{"cms-signed.pem", "CMS", want{"signed data", "data", true, false, 2, 0, 1}},
		{"cms-signed-detached.pem", "CMS", want{"signed data", "data", true, true, 1, 0, 1}},
		{"cms-enveloped.pem", "CMS", want{contentType: "enveloped data"}},
	}
	for _, test := range tests {
		p, err := ParsePKCS7(fixtureBlock(t, test.file, test.typ))
		if err != nil {
			t.Errorf("%s: %v", test.file, err)
			continue
		}
		got := want{p.ContentType, p.EncapsulatedContentType, p.SignedData, p.Detached, len(p.Certificates), len(p.CRLs), p.Signers}
		if got != test.want {
			t.Errorf("%s: want %+v, got %+v", test.file, test.want, got)
		}
	}

	signed := fixtureBlock(t, "cms-signed.pem", "CMS")
	errTests := []struct {
		desc    string
		input   []byte
		wantErr string
	}{
		{"BER", fixtureBlock(t, "cms-signed-ber.pem", "CMS"), "BER indefinite-length encoding is valid, but this parser only reads DER"},
		{"malformed", []byte{0}, "malformed ContentInfo"},
		{"trailing data", append(append([]byte{}, signed...), 0), "trailing data"},
		{"truncated", signed[:len(signed)-10], "malformed ContentInfo"},
		{"signed data without content", []byte{0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02}, "malformed content"},
	}
	for _, test := range errTests {
		if p, err := ParsePKCS7(test.input); err == nil || !strings.Contains(err.Error(), test.wantErr) {
			t.Errorf("%s: want error containing %q, got %+v, %v", test.desc, test.wantErr, p, err)
		}
	}
}

func TestUnsupportedCertificates(t *testing.T) {
	// Parse failures say when they're because Go doesn't support the key
	parseTests := []struct {
		file, typ string
		wantErr   string // "" means it parses
	}{
		{"secp256k1-cert.pem", "CERTIFICATE", "certificates with ECDSA:secp256k1 keys: curve " + NotSupportedByGo + " (x509: unsupported elliptic curve)"},
		{"ec-explicit-cert.pem", "CERTIFICATE", "certificates with ECDSA:<explicit curve> keys: curve " + NotSupportedByGo},
		{"secp256k1-csr.pem", "CERTIFICATE REQUEST", "CSRs with ECDSA:secp256k1 keys: curve " + NotSupportedByGo},
		{"ed448-csr.pem", "CERTIFICATE REQUEST", ""}, // crypto/x509 parses these, leaving the key nil
		{"ed448-cert.pem", "CERTIFICATE", ""},
	}
	for _, test := range parseTests {
		var err error
		if test.typ == "CERTIFICATE" {
			_, err = ParseCertificateDER(fixtureBlock(t, test.file, test.typ))
		} else {
			_, err = ParseCertificateRequestDER(fixtureBlock(t, test.file, test.typ))
		}
		if (err == nil) != (test.wantErr == "") || (err != nil && !strings.Contains(err.Error(), test.wantErr)) {
			t.Errorf("%s: want error %q, got %v", test.file, test.wantErr, err)
		}
	}
	// Truncated or malformed DER keeps crypto/x509's error
	if _, err := ParseCertificateDER([]byte{0x30, 0x00}); err == nil || strings.Contains(err.Error(), NotSupportedByGo) {
		t.Errorf("malformed: want crypto/x509's error, got %v", err)
	}

	// Keys and signature algorithms that crypto/x509 parses as unknown
	tests := []struct {
		file           string
		wantKey        string // Key algorithm if unsupported, else ""
		wantSig        string
		wantSupportSig bool
	}{
		{"ed448-cert.pem", "Ed448", "Ed448", false},
		{"ed448-signed-leaf-cert.pem", "", "Ed448", false},
		{"slhdsa-cert.pem", "SLH-DSA:SHA2-128f", "SLH-DSA-SHA2-128f", false},
		{"mlkem-cert.pem", "ML-KEM:768", "ML-DSA-44", true},
		{"rsapss-cert.pem", "RSA-PSS:2048", "SHA256-RSAPSS", true},
		{"dsa-cert.pem", "", "DSA-SHA256", true},
	}
	for _, test := range tests {
		cert := must(ParseCertificateDER(fixtureBlock(t, test.file, "CERTIFICATE")))
		key, err := CertificatePublicKey(cert)
		unsupported, isUnsupported := errors.AsType[*UnsupportedKeyAlgorithmError](err)
		switch {
		case test.wantKey == "" && (err != nil || key == nil):
			t.Errorf("%s: want a key, got %v", test.file, err)
		case test.wantKey != "" && (!isUnsupported || unsupported.Algorithm != test.wantKey):
			t.Errorf("%s: want unsupported %s, got %v, %v", test.file, test.wantKey, key, err)
		}
		if sig, supported := SignatureAlgorithmName(cert.SignatureAlgorithm, cert.Raw); sig != test.wantSig || supported != test.wantSupportSig {
			t.Errorf("%s: want signature %s (%t), got %s (%t)", test.file, test.wantSig, test.wantSupportSig, sig, supported)
		}
	}
	dsaCert := must(ParseCertificateDER(fixtureBlock(t, "dsa-cert.pem", "CERTIFICATE")))
	if _, ok := must(CertificatePublicKey(dsaCert)).(*DSAPublicKey); !ok {
		t.Errorf("dsa-cert.pem: want a *DSAPublicKey")
	}

	crl := must(x509.ParseRevocationList(fixtureBlock(t, "ed448-crl.pem", "X509 CRL")))
	if sig, supported := SignatureAlgorithmName(crl.SignatureAlgorithm, crl.Raw); sig != "Ed448" || supported {
		t.Errorf("ed448-crl.pem: want signature Ed448 (unsupported), got %s (%t)", sig, supported)
	}
}
