package codec

import (
	"encoding/pem"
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
