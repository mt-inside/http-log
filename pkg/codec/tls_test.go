package codec

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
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

// fixture reads a file from testdata (see testdata/gen.sh)
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	bytes, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return bytes
}

func TestParsePublicKey(t *testing.T) {
	rsaPKIX := must(ParsePublicKey(fixture(t, "rsa-public-key-pkix.pem")))
	leaf := must(ParseCertificate(fixture(t, "leaf.pem")))

	tests := []struct {
		name  string
		input []byte
		want  crypto.PublicKey // nil means just check it parses
	}{
		{"PKCS#1 RSA", fixture(t, "rsa-public-key-pkcs1.pem"), rsaPKIX},
		{"certificate", fixture(t, "leaf.pem"), leaf.PublicKey},
		{"PKIX ML-DSA", fixture(t, "mldsa44-public-key.pem"), nil},
		{"PKIX DSA", fixture(t, "dsa-public-key.pem"), nil},
	}
	for _, test := range tests {
		got, err := ParsePublicKey(test.input)
		if err != nil {
			t.Errorf("%s: %v", test.name, err)
			continue
		}
		if test.want != nil && !got.(publicKeyEqualer).Equal(test.want) {
			t.Errorf("%s: key doesn't match", test.name)
		}
	}
}

func TestParsePublicKeyErrors(t *testing.T) {
	block := func(typ string) []byte { return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: []byte{0}}) }
	tests := []struct {
		name    string
		input   []byte
		wantErr string
	}{
		{"not PEM", []byte("not pem"), "does not contain PEM-encoded data"},
		{"malformed PKIX", block("PUBLIC KEY"), "syntax error"},
		{"malformed PKCS#1", block("RSA PUBLIC KEY"), "syntax error"},
		{"malformed certificate", block("CERTIFICATE"), "malformed certificate"},
	}
	for _, test := range tests {
		got, err := ParsePublicKey(test.input)
		if got != nil || err == nil || !strings.Contains(err.Error(), test.wantErr) {
			t.Errorf("%s: want error containing %q, got %T, %v", test.name, test.wantErr, got, err)
		}
	}
}

func TestUnsupportedKeyAlgorithms(t *testing.T) {
	const algorithm, curve = "algorithm " + NotSupportedByGo, "curve " + NotSupportedByGo
	tests := []struct {
		file            string
		wantAlgorithm   string
		wantUnsupported string
		wantFingerprint bool
	}{
		{"ed448-public-key.pem", "Ed448", algorithm, true},
		{"ed448-private-key.pem", "Ed448", algorithm, false},
		{"x448-public-key.pem", "ECDH:X448", algorithm, true},
		{"mlkem768-public-key.pem", "ML-KEM:768", algorithm, true},
		{"mlkem768-private-key.pem", "ML-KEM:768", algorithm, false},
		{"rsapss-public-key.pem", "RSA-PSS:2048", algorithm, true},
		{"secp256k1-public-key.pem", "ECDSA:secp256k1", curve, true},
		{"mldsa44-expanded.pem", "ML-DSA:44", "private keys without their seed are " + NotSupportedByGo, false},
	}
	for _, test := range tests {
		input := fixture(t, test.file)
		block, _ := pem.Decode(input)
		var err error
		if block.Type == "PRIVATE KEY" {
			_, err = ParsePrivateKey(input)
		} else {
			_, err = ParsePublicKey(input)
		}
		got, ok := errors.AsType[*UnsupportedKeyAlgorithmError](err)
		if !ok {
			t.Errorf("%s: want UnsupportedKeyAlgorithmError, got %v", test.file, err)
			continue
		}
		if got.Algorithm != test.wantAlgorithm || got.Unsupported != test.wantUnsupported {
			t.Errorf("%s: want %q, %q; got %q, %q", test.file, test.wantAlgorithm, test.wantUnsupported, got.Algorithm, got.Unsupported)
		}
		var wantFingerprint string
		if test.wantFingerprint {
			wantFingerprint = sha256Base64(block.Bytes) // The public key's SPKI is the whole block
		}
		if got.SPKIFingerprint != wantFingerprint {
			t.Errorf("%s: want fingerprint %q, got %q", test.file, wantFingerprint, got.SPKIFingerprint)
		}
	}
}

type testKeys struct {
	rsa     *rsa.PrivateKey
	ecdsa   *ecdsa.PrivateKey
	ed25519 ed25519.PrivateKey
	x25519  *ecdh.PrivateKey
	mldsa   *mldsa.PrivateKey
}

// must is for fixture setup, where failure is a broken test environment, not a test failure
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func newTestKeys(t *testing.T) testKeys {
	t.Helper()
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	return testKeys{
		rsa:     must(rsa.GenerateKey(rand.Reader, 2048)),
		ecdsa:   newKey(t),
		ed25519: must(ed, err),
		x25519:  must(ecdh.X25519().GenerateKey(rand.Reader)),
		mldsa:   must(mldsa.GenerateKey(mldsa.MLDSA65())),
	}
}

type publicKeyEqualer interface {
	Equal(crypto.PublicKey) bool
}

func TestParsePrivateKey(t *testing.T) {
	k := newTestKeys(t)
	pkcs8 := func(key any) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: must(x509.MarshalPKCS8PrivateKey(key))})
	}
	openssh := func(key any) []byte {
		return pem.EncodeToMemory(must(ssh.MarshalPrivateKey(key, "")))
	}

	tests := []struct {
		name  string
		input []byte
		want  PrivateKey
	}{
		{"PKCS#8 RSA", pkcs8(k.rsa), k.rsa},
		{"PKCS#8 ECDSA", pkcs8(k.ecdsa), k.ecdsa},
		{"PKCS#8 Ed25519", pkcs8(k.ed25519), k.ed25519},
		{"PKCS#8 X25519", pkcs8(k.x25519), k.x25519},
		{"PKCS#8 ML-DSA", pkcs8(k.mldsa), k.mldsa},
		{"PKCS#1 RSA", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k.rsa)}), k.rsa},
		{"SEC1 ECDSA", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: must(x509.MarshalECPrivateKey(k.ecdsa))}), k.ecdsa},
		{"OpenSSH RSA", openssh(k.rsa), k.rsa},
		{"OpenSSH ECDSA", openssh(k.ecdsa), k.ecdsa},
		{"OpenSSH Ed25519", openssh(k.ed25519), k.ed25519},
	}

	// From OpenSSL, in formats Go can't make
	dsaPub := must(ParsePublicKey(fixture(t, "dsa-public-key.pem")))
	mldsaPub := must(ParsePublicKey(fixture(t, "mldsa44-public-key.pem")))
	fixtures := []struct {
		name    string
		input   []byte
		wantPub crypto.PublicKey
	}{
		{"OpenSSL DSA", fixture(t, "dsa-private-key.pem"), dsaPub},
		{"PKCS#8 DSA", fixture(t, "dsa-private-key-pkcs8.pem"), dsaPub},
		{"PKCS#8 ML-DSA, seed", fixture(t, "mldsa44-seed.pem"), mldsaPub},
		{"PKCS#8 ML-DSA, seed and expanded key", fixture(t, "mldsa44-both.pem"), mldsaPub},
	}
	for _, test := range fixtures {
		got, err := ParsePrivateKey(test.input)
		if err != nil {
			t.Errorf("%s: %v", test.name, err)
			continue
		}
		if !reflect.DeepEqual(got.Public(), test.wantPub) {
			t.Errorf("%s: public key doesn't match", test.name)
		}
	}

	for _, test := range tests {
		got, err := ParsePrivateKey(test.input)
		if err != nil {
			t.Errorf("%s: %v", test.name, err)
			continue
		}
		// Same concrete type, eg ed25519.PrivateKey not *ed25519.PrivateKey, whatever the format
		if reflect.TypeOf(got) != reflect.TypeOf(test.want) {
			t.Errorf("%s: want %T, got %T", test.name, test.want, got)
			continue
		}
		if !got.Public().(publicKeyEqualer).Equal(test.want.Public()) {
			t.Errorf("%s: public key doesn't match", test.name)
		}
	}
}

// Encrypted PKCS#8 fixtures, made by openssl (Go can't encrypt PKCS#8) from a throwaway P-256 key, passphrase "x"
const (
	// openssl pkcs8 -topk8 -v2 aes-128-cbc -v2prf hmacWithSHA512 -iter 4096
	pkcs8PBKDF2 = `-----BEGIN ENCRYPTED PRIVATE KEY-----
MIH0MF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBBOs8ncANwUDs8Cc64n
xB3AAgIQADAMBggqhkiG9w0CCwUAMB0GCWCGSAFlAwQBAgQQd4E7dtqMH1z/7jNE
7XpT2gSBkI82vK72BW1nE/iSisunogLl5lx8VDdfLorpeGRU6i9s2caGlwosEfDJ
9AeU1C82EN2G9TJAqp69TiePX6Y8qL2MOaUTHyM/qfeb2g4iDIosjrVuNbTadSa4
EIPnEwV1wOVZF06IJjGcLCY2AVAjaH+E0VyH0yomi/gunkYYsgIYrPlUpCJ7dhS2
UdvyK7Xipg==
-----END ENCRYPTED PRIVATE KEY-----
`
	// openssl pkcs8 -topk8 -scrypt -scrypt_N 16384 -scrypt_r 8 -scrypt_p 1
	pkcs8Scrypt = `-----BEGIN ENCRYPTED PRIVATE KEY-----
MIHsMFcGCSqGSIb3DQEFDTBKMCkGCSsGAQQB2kcECzAcBBDFrgY9vxgOFIB4iRZ5
7i54AgJAAAIBCAIBATAdBglghkgBZQMEASoEEDaGstMyy9J+R32/hOktutcEgZB5
y36Y5g4LGa+mpLm4JSv/8e9r69COTPWl6YWdhKSxOdWjDjH58m4HcG53jDOEhgEV
006ZfPAxNwNRehOyPGninIdI1VThJrYClsZnYb5y+XGb4eCT5sBUgCdehSPy+UM7
jUDBeDYM+XF1SQfnUAAOBVut444hkzLi/vY4cXakyXMXb4mBf9kA5X73WnrpSMg=
-----END ENCRYPTED PRIVATE KEY-----
`
	// openssl pkcs8 -topk8 -v1 PBE-SHA1-3DES -iter 2048
	pkcs8PKCS12 = `-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGxMBwGCiqGSIb3DQEMAQMwDgQIl3QbEbzZfoICAggABIGQ2mwurfxeS72IK1Qk
Tq7FvArf2Gpd61rUh9l49ycW6igZ9MD0PsHFIydBfq1pmkLLkjHQlbiGedweDYDB
Mx45aeSTHsr2rX/9jSfYAN1TW2jUJJR15dAsrPszQBMRsB6hZBEwvRy3Y5Z+txf/
iXQ+RP71PmqDSRiqe5VfupTymhJ5oAWEl6SIoaMoiEd/+On1
-----END ENCRYPTED PRIVATE KEY-----
`
)

func TestParsePrivateKeyErrors(t *testing.T) {
	ecKey := newKey(t)
	block := func(typ string, headers map[string]string) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: typ, Headers: headers, Bytes: []byte{0}})
	}
	legacy := func(typ string) []byte {
		return block(typ, map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-256-CBC,00"})
	}
	const legacyEnc = "OpenSSL legacy PEM: AES-256-CBC, key from EVP_BytesToKey-MD5 (1 iteration)"

	type encrypted struct {
		pub        crypto.PublicKey // nil means not recoverable
		algorithm  string
		encryption string
	}
	tests := []struct {
		name      string
		input     []byte
		encrypted *encrypted // nil means a plain error
	}{
		{"not PEM", []byte("not pem"), nil},
		{"unsupported block type", block("CERTIFICATE", nil), nil},
		{"malformed PKCS#8", block("PRIVATE KEY", nil), nil},
		{"malformed OpenSSH", block("OPENSSH PRIVATE KEY", nil), nil},
		{"malformed OpenSSL DSA", block("DSA PRIVATE KEY", nil), nil},
		{"malformed encrypted PKCS#8", block("ENCRYPTED PRIVATE KEY", nil), nil},
		{"legacy-encrypted PKCS#1", legacy("RSA PRIVATE KEY"), &encrypted{nil, "RSA", legacyEnc}},
		{"legacy-encrypted SEC1", legacy("EC PRIVATE KEY"), &encrypted{nil, "ECDSA", legacyEnc}},
		{"legacy-encrypted DSA", legacy("DSA PRIVATE KEY"), &encrypted{nil, "DSA", legacyEnc}},
		{"encrypted PKCS#8, PBKDF2", []byte(pkcs8PBKDF2), &encrypted{nil, "", "PKCS#8 PBES2: AES-128-CBC, key from PBKDF2-HMAC-SHA512 (4096 iterations)"}},
		{"encrypted PKCS#8, scrypt", []byte(pkcs8Scrypt), &encrypted{nil, "", "PKCS#8 PBES2: AES-256-CBC, key from scrypt (N=16384, r=8, p=1)"}},
		{"encrypted PKCS#8, PKCS#12 PBE", []byte(pkcs8PKCS12), &encrypted{nil, "", "PKCS#8 PKCS#12 PBE: 3DES-CBC (3-key), key from PKCS#12-KDF-SHA1 (2048 iterations)"}},
		{
			"encrypted OpenSSH",
			pem.EncodeToMemory(must(ssh.MarshalPrivateKeyWithPassphrase(ecKey, "", []byte("passphrase")))),
			&encrypted{&ecKey.PublicKey, "", "OpenSSH: aes256-ctr, key from bcrypt-pbkdf (16 rounds)"},
		},
	}

	for _, test := range tests {
		got, err := ParsePrivateKey(test.input)
		if err == nil {
			t.Errorf("%s: want error, got %T", test.name, got)
			continue
		}
		encErr, isEnc := errors.AsType[*EncryptedPrivateKeyError](err)
		if isEnc != (test.encrypted != nil) {
			t.Errorf("%s: want encrypted %t, got error %v", test.name, test.encrypted != nil, err)
			continue
		}
		if !isEnc {
			continue
		}
		want := test.encrypted
		switch {
		case want.pub == nil && encErr.PublicKey != nil:
			t.Errorf("%s: want no public key, got %T", test.name, encErr.PublicKey)
		case want.pub != nil && (encErr.PublicKey == nil || !encErr.PublicKey.(publicKeyEqualer).Equal(want.pub)):
			t.Errorf("%s: public key doesn't match", test.name)
		}
		if encErr.Algorithm != want.algorithm {
			t.Errorf("%s: want algorithm %q, got %q", test.name, want.algorithm, encErr.Algorithm)
		}
		if encErr.Encryption != want.encryption {
			t.Errorf("%s: want encryption %q, got %q", test.name, want.encryption, encErr.Encryption)
		}
	}
}

func TestKeyFingerprints(t *testing.T) {
	k := newTestKeys(t)
	p224 := must(ecdsa.GenerateKey(elliptic.P224(), rand.Reader))

	tests := []struct {
		name    string
		key     crypto.PublicKey
		wantSSH bool
	}{
		{"RSA", &k.rsa.PublicKey, true},
		{"ECDSA:P-256", &k.ecdsa.PublicKey, true},
		{"ECDSA:P-224", &p224.PublicKey, false},
		{"Ed25519", k.ed25519.Public(), true},
		{"X25519", k.x25519.PublicKey(), false},
		{"ML-DSA:65", k.mldsa.PublicKey(), true},
	}

	for _, test := range tests {
		// Every type with a SubjectPublicKeyInfo encoding has an SPKI fingerprint
		spki, err := SPKIFingerprint(test.key)
		if err != nil {
			t.Errorf("%s: SPKI: %v", test.name, err)
		} else if sum, err := base64.StdEncoding.DecodeString(spki); err != nil || len(sum) != 32 {
			t.Errorf("%s: SPKI: want base64 SHA-256, got %q", test.name, spki)
		}

		sshFP, err := SSHFingerprint(test.key)
		if (err == nil) != test.wantSSH {
			t.Errorf("%s: SSH: want fingerprint %t, got %q, err %v", test.name, test.wantSSH, sshFP, err)
		} else if test.wantSSH && !strings.HasPrefix(sshFP, "SHA256:") {
			t.Errorf("%s: SSH: want SHA256:..., got %q", test.name, sshFP)
		}
	}

	// DSA's are computed here rather than by the stdlib, so are checked against OpenSSL's and OpenSSH's
	want := strings.Fields(string(fixture(t, "dsa-public-key.fingerprints")))
	dsaKey := must(ParsePublicKey(fixture(t, "dsa-public-key.pem")))
	if got, err := SPKIFingerprint(dsaKey); err != nil || got != want[0] {
		t.Errorf("DSA: SPKI: want %s, got %s, err %v", want[0], got, err)
	}
	if got, err := SSHFingerprint(dsaKey); err != nil || got != want[1] {
		t.Errorf("DSA: SSH: want %s, got %s, err %v", want[1], got, err)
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
