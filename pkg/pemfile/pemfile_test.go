package pemfile

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/logrusorgru/aurora/v4"

	"github.com/mt-inside/http-log/pkg/codec"
	"github.com/mt-inside/http-log/pkg/output"
)

var styler = output.NewTtyStyler(aurora.New(aurora.WithColors(false)))

// fixture reads a file from codec's testdata (see its gen.sh)
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	bytes, err := os.ReadFile(filepath.Join("..", "codec", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return bytes
}

// unparseable are fixtures that are meant to fail
var unparseable = []string{"cms-signed-ber.pem", "secp256k1-cert.pem", "secp256k1-csr.pem", "ec-explicit-cert.pem"}

func TestDescribe(t *testing.T) {
	tests := []struct {
		file string   // Fixtures to concatenate, separated by +
		want []string // Substrings of the output, in order
	}{
		{"leaf.pem", []string{"0: [", "CN=leaf.example", "SANs: DNS leaf.example"}},
		{"x509-certificate.pem", []string{"CN=leaf.example"}},
		{"trusted-certificate.pem", []string{"OpenSSL trust settings for CN=Test CA", "alias: My CA", "trusted for: serverAuth, clientAuth", "rejected for: emailProtection", "0: [", "CN=Test CA"}},
		{"new-certificate-request.pem", []string{"sub: CN=leaf.example"}},
		{"pkcs7.pem", []string{"PKCS#7/CMS signed data (certificates and CRLs only)", "certificates: 2", "CRLs: 1", "CN=leaf.example", "CN=Test CA", "CRL [", "signature: verified with CN=Test CA's key"}},
		{"cms-signed.pem", []string{"PKCS#7/CMS signed data\n", "certificates: 2", "signers: 1 (signatures not verified)", "content: data, encapsulated", "CN=leaf.example"}},
		{"cms-signed-detached.pem", []string{"signers: 1 (signatures not verified)", "content: data, detached"}},
		{"cms-enveloped.pem", []string{"PKCS#7/CMS enveloped data (contents not described)"}},
		{"crl.pem+ca.pem", []string{"CN=Test CA", "CRL [", "signature: verified with CN=Test CA's key"}},
		{"crl.pem", []string{"CRL [", "CN=Test CA number 5 sig ECDSA-SHA256", "signature: issuer's certificate not in input", "revoked: 2", "1001 at 2025-01-02 03:04:05Z: key compromise", "2002 at 2025-02-03 04:05:06Z\n"}},
		{"rsa-public-key-pkcs1.pem", []string{"public key RSA:2048", "spki sha256: "}},
		{"dsa-public-key.pem", []string{"public key DSA:1024"}},
		{"rsa-private-key-pkcs1.pem", []string{"private key RSA:2048", "ssh: SHA256:"}},
		{"rsa-private-key-pkcs8-encrypted.pem", []string{"private key <unknown algorithm> (passphrase protected)", "encryption: PKCS#8 PBES2: AES-256-CBC, key from PBKDF2-HMAC-SHA256"}},
		{"rsa-private-key-pkcs1-encrypted.pem", []string{"private key RSA (passphrase protected)", "encryption: OpenSSL legacy PEM: AES-128-CBC"}},
		{"openssh-private-key-encrypted.pem", []string{"private key Ed25519 (passphrase protected)", "ssh: SHA256:", "encryption: OpenSSH: aes256-ctr, key from bcrypt-pbkdf"}},
		{"ec-private-key-sec1.pem", []string{"private key ECDSA:P-384"}},
		{"x25519-public-key.pem", []string{"public key ECDH:X25519", "ssh: <n/a>"}},
		{"dsa-private-key.pem", []string{"private key DSA:1024"}},
		{"dsa-private-key-pkcs8.pem", []string{"private key DSA:1024"}},
		{"mldsa44-both.pem", []string{"private key ML-DSA:44"}},
		{"ed448-public-key.pem", []string{"public key Ed448 (algorithm %[1]s)", "spki sha256: "}},
		{"mlkem768-private-key.pem", []string{"private key ML-KEM:768 (algorithm %[1]s)", "spki sha256: <n/a>"}},
		{"mldsa44-expanded.pem", []string{"private key ML-DSA:44 (private keys without their seed are %[1]s)"}},
		{"secp256k1-public-key.pem", []string{"public key ECDSA:secp256k1 (curve %[1]s)"}},
		{"ed448-cert.pem", []string{"CN=ed448 Ed448 (algorithm %[1]s) sig Ed448 (algorithm %[1]s)"}},
		{"ed448-signed-leaf-cert.pem", []string{"CN=leaf.example ECDSA:P-256 sig Ed448 (algorithm %[1]s)"}},
		{"ed448-crl.pem+ed448-cert.pem", []string{"CRL [", "sig Ed448 (algorithm %[1]s)", "signature: can't be checked with CN=ed448's key: algorithm %[1]s"}},
		{"mlkem-cert.pem", []string{"CN=mlkem ML-KEM:768 (algorithm %[1]s) sig ML-DSA-44"}},
		{"slhdsa-cert.pem", []string{"SLH-DSA:SHA2-128f (algorithm %[1]s) sig SLH-DSA-SHA2-128f (algorithm %[1]s)"}},
		{"rsapss-cert.pem", []string{"RSA-PSS:2048 (algorithm %[1]s) sig SHA256-RSAPSS"}},
		{"dsa-cert.pem", []string{"CN=dsa DSA:1024 sig DSA-SHA256"}},
		{"ec-params-and-key.pem", []string{"EC parameters P-256", "private key ECDSA:P-256"}},
		{"ec-params-secp256k1.pem", []string{"EC parameters secp256k1"}},
		{"ec-params-explicit.pem", []string{"EC parameters P-256 (explicit)"}},
		{"dh-params-ffdhe2048.pem", []string{"DH parameters: prime 2048 bits, generator 2"}},
		{"dh-params-512.pem", []string{"DH parameters: prime 512 bits, generator 2"}},
		{"dh-params-x942.pem", []string{"DH:X9.42 parameters: prime 2048 bits, subgroup 256 bits"}},
		{"dsa-params.pem", []string{"DSA parameters: prime 1024 bits, subgroup 224 bits"}},
	}
	for _, test := range tests {
		var input []byte
		for file := range strings.SplitSeq(test.file, "+") {
			input = append(input, fixture(t, file)...)
		}
		got, errs := Describe(styler, input)
		if len(errs) != 0 {
			t.Errorf("%s: %v", test.file, errs)
		}
		rest := got
		for _, want := range test.want {
			want = strings.ReplaceAll(want, "%[1]s", codec.NotSupportedByGo)
			i := strings.Index(rest, want)
			if i < 0 {
				t.Errorf("%s: want %q (in order) in:\n%s", test.file, want, got)
				break
			}
			rest = rest[i+len(want):]
		}
	}

	// Every fixture, in one file
	var all []byte
	files, err := filepath.Glob(filepath.Join("..", "codec", "testdata", "*.pem"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if !slices.Contains(unparseable, filepath.Base(f)) {
			all = append(all, fixture(t, filepath.Base(f))...)
		}
	}
	if got, errs := Describe(styler, all); len(errs) != 0 {
		t.Errorf("all fixtures: %v\n%s", errs, got)
	}
}

func TestDescribeErrors(t *testing.T) {
	malformed := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{0}})
	tests := []struct {
		desc     string
		input    []byte
		wantErrs []string
		wantOut  []string // Substrings of the output
	}{
		{"no PEM", []byte("not pem"), []string{"input contains no PEM-encoded data"}, []string{"Error input contains no PEM-encoded data"}},
		{
			"bad blocks don't stop the rest",
			append(append(malformed, fixture(t, "secp256k1-cert.pem")...), fixture(t, "leaf.pem")...),
			[]string{"block 1 (PUBLIC KEY): ", "block 2 (CERTIFICATE): "},
			[]string{"Error block 1 (PUBLIC KEY)", "Error block 2 (CERTIFICATE)", "CN=leaf.example"},
		},
		{"BER", fixture(t, "cms-signed-ber.pem"), []string{"block 1 (CMS): BER indefinite-length encoding is valid, but this parser only reads DER"}, nil},
		{"certificate, unsupported curve", fixture(t, "secp256k1-cert.pem"), []string{"block 1 (CERTIFICATE): certificates with ECDSA:secp256k1 keys: curve " + codec.NotSupportedByGo + " (x509: unsupported elliptic curve)"}, nil},
		{"CSR, unsupported curve", fixture(t, "secp256k1-csr.pem"), []string{"block 1 (CERTIFICATE REQUEST): CSRs with ECDSA:secp256k1 keys: curve " + codec.NotSupportedByGo}, nil},
		{"certificate, explicit curve", fixture(t, "ec-explicit-cert.pem"), []string{"block 1 (CERTIFICATE): certificates with ECDSA:<explicit curve> keys: curve " + codec.NotSupportedByGo + " (x509: invalid ECDSA parameters)"}, nil},
		{"malformed certificate", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0}}), []string{"block 1 (CERTIFICATE): x509: malformed certificate"}, nil},
	}
	for _, test := range tests {
		got, errs := Describe(styler, test.input)
		if len(errs) != len(test.wantErrs) {
			t.Errorf("%s: want %d errors, got %v", test.desc, len(test.wantErrs), errs)
			continue
		}
		for i, want := range test.wantErrs {
			if !strings.Contains(errs[i].Error(), want) {
				t.Errorf("%s: error %d: want %q, got %v", test.desc, i, want, errs[i])
			}
		}
		for _, want := range test.wantOut {
			if !strings.Contains(got, want) {
				t.Errorf("%s: want %q in:\n%s", test.desc, want, got)
			}
		}
	}
}
