package codec

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"slices"
	"testing"
	"time"
)

type testCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func template(cn string, serial int64) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
}

// sign creates a cert for subject cn with key, issued by issuerTmpl's subject and signed with issuerKey.
// issuerTmpl/issuerKey nil means self-signed.
func sign(t *testing.T, cn string, key *ecdsa.PrivateKey, issuerTmpl *x509.Certificate, issuerKey *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	tmpl := template(cn, time.Now().UnixNano())
	if issuerTmpl == nil {
		issuerTmpl, issuerKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuerTmpl, &key.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func issue(t *testing.T, cn string, issuer *testCert) *testCert {
	t.Helper()
	key := newKey(t)
	if issuer == nil {
		return &testCert{sign(t, cn, key, nil, nil), key}
	}
	return &testCert{sign(t, cn, key, issuer.cert, issuer.key), key}
}

type fixtures struct {
	root, intermediate, leaf1, leaf2, unrelated *testCert
	// impostor has the same subject name as intermediate but a different key
	impostor *testCert
	// crossA and crossB each issued the other
	crossA, crossB *x509.Certificate
}

func newFixtures(t *testing.T) fixtures {
	t.Helper()
	f := fixtures{}
	f.root = issue(t, "root", nil)
	f.intermediate = issue(t, "intermediate", f.root)
	f.leaf1 = issue(t, "leaf1", f.intermediate)
	f.leaf2 = issue(t, "leaf2", f.intermediate)
	f.unrelated = issue(t, "unrelated", nil)
	f.impostor = issue(t, "intermediate", nil)

	keyA, keyB := newKey(t), newKey(t)
	f.crossA = sign(t, "crossA", keyA, template("crossB", 1), keyB)
	f.crossB = sign(t, "crossB", keyB, template("crossA", 2), keyA)

	return f
}

func TestIssuedBy(t *testing.T) {
	f := newFixtures(t)

	tests := []struct {
		name          string
		child, parent *x509.Certificate
		want          bool
	}{
		{"leaf by intermediate", f.leaf1.cert, f.intermediate.cert, true},
		{"intermediate by root", f.intermediate.cert, f.root.cert, true},
		{"cross-signed A by B", f.crossA, f.crossB, true},
		{"cross-signed B by A", f.crossB, f.crossA, true},
		{"self-signed cert vs itself", f.root.cert, f.root.cert, false},
		{"grandparent: name mismatch", f.leaf1.cert, f.root.cert, false},
		{"reversed: parent by child", f.intermediate.cert, f.leaf1.cert, false},
		{"unrelated", f.leaf1.cert, f.unrelated.cert, false},
		{"impostor: name matches, signature doesn't", f.leaf1.cert, f.impostor.cert, false},
	}

	for _, test := range tests {
		if got := IssuedBy(test.child, test.parent); got != test.want {
			t.Errorf("%s: want %v, got %v", test.name, test.want, got)
		}
	}
}

func TestParseCertificateAndRequest(t *testing.T) {
	key := newKey(t)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: sign(t, "leaf", key, nil, nil).Raw})
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "leaf"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

	if cert, err := ParseCertificate(certPEM); err != nil || cert.Subject.CommonName != "leaf" {
		t.Errorf("ParseCertificate: want CN leaf, got %v, err %v", cert, err)
	}
	if csr, err := ParseCertificateRequest(csrPEM); err != nil || csr.Subject.CommonName != "leaf" {
		t.Errorf("ParseCertificateRequest: want CN leaf, got %v, err %v", csr, err)
	}

	// Each must fail with an error, never (nil, nil)
	bad := []struct {
		name  string
		input []byte
	}{
		{"not PEM", []byte("not pem")},
		{"malformed DER", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0}})},
	}
	for _, test := range bad {
		if cert, err := ParseCertificate(test.input); err == nil {
			t.Errorf("ParseCertificate %s: want error, got %v", test.name, cert)
		}
		if csr, err := ParseCertificateRequest(test.input); err == nil {
			t.Errorf("ParseCertificateRequest %s: want error, got %v", test.name, csr)
		}
	}
}

func TestGroupChains(t *testing.T) {
	f := newFixtures(t)
	root, intermediate, leaf1, leaf2, unrelated, impostor := f.root.cert, f.intermediate.cert, f.leaf1.cert, f.leaf2.cert, f.unrelated.cert, f.impostor.cert

	type chains = [][]*x509.Certificate
	tests := []struct {
		name  string
		input []*x509.Certificate
		want  chains
	}{
		{"empty", nil, nil},
		{"single self-signed", []*x509.Certificate{root}, chains{{root}}},
		{"single leaf, issuer absent", []*x509.Certificate{leaf1}, chains{{leaf1}}},
		{"ordered chain", []*x509.Certificate{leaf1, intermediate, root}, chains{{leaf1, intermediate, root}}},
		{"reversed chain", []*x509.Certificate{root, intermediate, leaf1}, chains{{leaf1, intermediate, root}}},
		{"two unrelated", []*x509.Certificate{root, unrelated}, chains{{root}, {unrelated}}},
		{
			"shuffled, shared intermediate, unrelated interleaved",
			[]*x509.Certificate{root, leaf1, unrelated, intermediate, leaf2},
			chains{{leaf1, intermediate, root}, {unrelated}, {leaf2, intermediate, root}},
		},
		{"impostor not linked", []*x509.Certificate{leaf1, impostor}, chains{{leaf1}, {impostor}}},
		{"cycle falls back to input order", []*x509.Certificate{f.crossB, f.crossA}, chains{{f.crossB, f.crossA}}},
	}

	cns := func(cs chains) [][]string {
		var out [][]string
		for _, c := range cs {
			var names []string
			for _, cert := range c {
				names = append(names, cert.Subject.CommonName)
			}
			out = append(out, names)
		}
		return out
	}

	for _, test := range tests {
		got := GroupChains(test.input)
		// Compare by pointer (impostor shares intermediate's CN); render CNs for the failure message
		if !slices.EqualFunc(got, test.want, slices.Equal) {
			t.Errorf("%s: want %v, got %v", test.name, cns(test.want), cns(got))
		}
	}
}

func TestHandshakeSignatureSchemes(t *testing.T) {
	mustKey := func(k any, err error) any {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	rsa1024 := &mustKey(rsa.GenerateKey(rand.Reader, 1024)).(*rsa.PrivateKey).PublicKey
	rsa2048 := &mustKey(rsa.GenerateKey(rand.Reader, 2048)).(*rsa.PrivateKey).PublicKey
	p384 := &mustKey(ecdsa.GenerateKey(elliptic.P384(), rand.Reader)).(*ecdsa.PrivateKey).PublicKey
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mldsa65 := mustKey(mldsa.GenerateKey(mldsa.MLDSA65())).(*mldsa.PrivateKey).PublicKey()

	tls13PSS := []tls.SignatureScheme{tls.PSSWithSHA256, tls.PSSWithSHA384, tls.PSSWithSHA512}
	tls12RSA := append(slices.Clone(tls13PSS), tls.PKCS1WithSHA256, tls.PKCS1WithSHA384, tls.PKCS1WithSHA512)
	tls12ECDSA := []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.ECDSAWithP384AndSHA384, tls.ECDSAWithP521AndSHA512}

	cases := []struct {
		name string
		vers uint16
		pub  crypto.PublicKey
		want []tls.SignatureScheme
	}{
		{"1.3 RSA: PSS only", tls.VersionTLS13, rsa2048, tls13PSS},
		{"1.3 RSA-1024: too small for PSS-SHA512", tls.VersionTLS13, rsa1024, tls13PSS[:2]},
		{"1.3 ECDSA: bound to curve", tls.VersionTLS13, p384, []tls.SignatureScheme{tls.ECDSAWithP384AndSHA384}},
		{"1.3 Ed25519", tls.VersionTLS13, edPub, []tls.SignatureScheme{tls.Ed25519}},
		{"1.3 ML-DSA", tls.VersionTLS13, mldsa65, []tls.SignatureScheme{tls.MLDSA65}},
		{"1.2 RSA: PSS and PKCS1", tls.VersionTLS12, rsa2048, tls12RSA},
		{"1.2 ECDSA: any hash", tls.VersionTLS12, p384, tls12ECDSA},
		{"1.2 Ed25519", tls.VersionTLS12, edPub, []tls.SignatureScheme{tls.Ed25519}},
		{"1.2 ML-DSA: not defined", tls.VersionTLS12, mldsa65, nil},
		{"1.1: no negotiation", tls.VersionTLS11, rsa2048, nil},
		{"non-signing key", tls.VersionTLS13, "not a key", nil},
	}
	for _, c := range cases {
		if got := HandshakeSignatureSchemes(c.vers, c.pub); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}

	// Inference picks the peer's first preference that the key can make, which is what crypto/tls does
	inferCases := []struct {
		name    string
		vers    uint16
		pub     crypto.PublicKey
		offered []tls.SignatureScheme
		want    tls.SignatureScheme
		wantOk  bool
	}{
		{"peer prefers PSS-SHA384", tls.VersionTLS13, rsa2048, []tls.SignatureScheme{tls.Ed25519, tls.PSSWithSHA384, tls.PSSWithSHA256}, tls.PSSWithSHA384, true},
		{"1.3 skips PKCS1", tls.VersionTLS13, rsa2048, []tls.SignatureScheme{tls.PKCS1WithSHA256, tls.PSSWithSHA512}, tls.PSSWithSHA512, true},
		{"1.2 allows PKCS1", tls.VersionTLS12, rsa2048, []tls.SignatureScheme{tls.PKCS1WithSHA256, tls.PSSWithSHA512}, tls.PKCS1WithSHA256, true},
		{"1.3 ECDSA ignores other curves", tls.VersionTLS13, p384, []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.ECDSAWithP384AndSHA384}, tls.ECDSAWithP384AndSHA384, true},
		{"nothing fits", tls.VersionTLS13, mldsa65, []tls.SignatureScheme{tls.Ed25519, tls.PSSWithSHA256}, 0, false},
	}
	for _, c := range inferCases {
		got, ok := InferHandshakeSignatureScheme(c.vers, c.pub, c.offered)
		if got != c.want || ok != c.wantOk {
			t.Errorf("%s: got %v, %v; want %v, %v", c.name, got, ok, c.want, c.wantOk)
		}
	}
}
