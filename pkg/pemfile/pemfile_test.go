package pemfile

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/logrusorgru/aurora/v4"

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
var unparseable = []string{"mldsa44-expanded.pem", "cms-signed-ber.pem"}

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
		{"ed448-public-key.pem", []string{"public key Ed448 (algorithm not supported by Go)", "spki sha256: "}},
		{"mlkem768-private-key.pem", []string{"private key ML-KEM:768 (algorithm not supported by Go)", "spki sha256: <n/a>"}},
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
			append(append(malformed, fixture(t, "mldsa44-expanded.pem")...), fixture(t, "leaf.pem")...),
			[]string{"block 1 (PUBLIC KEY): ", "block 2 (PRIVATE KEY): x509: semi-expanded ML-DSA private keys"},
			[]string{"Error block 1 (PUBLIC KEY)", "Error block 2 (PRIVATE KEY)", "CN=leaf.example"},
		},
		{"BER", fixture(t, "cms-signed-ber.pem"), []string{"block 1 (CMS): BER indefinite-length encoding isn't supported"}, nil},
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
