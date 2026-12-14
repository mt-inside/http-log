package codec

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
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
		if !slices.EqualFunc(got, test.want, func(a, b []*x509.Certificate) bool { return slices.Equal(a, b) }) {
			t.Errorf("%s: want %v, got %v", test.name, cns(test.want), cns(got))
		}
	}
}
