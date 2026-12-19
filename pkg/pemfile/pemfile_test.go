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
var unparseable = []string{"mldsa44-expanded.pem"}

func TestDescribe(t *testing.T) {
	tests := []struct {
		file string
		want []string // Substrings of the output, in order
	}{
		{"leaf.pem", []string{"0: [", "CN=leaf.example", "SANs: DNS leaf.example"}},
		{"x509-certificate.pem", []string{"CN=leaf.example"}},
		{"new-certificate-request.pem", []string{"sub: CN=leaf.example"}},
		{"rsa-public-key-pkcs1.pem", []string{"public key RSA:2048", "spki sha256: "}},
		{"dsa-public-key.pem", []string{"public key DSA:1024"}},
		{"dsa-private-key.pem", []string{"private key DSA:1024"}},
		{"dsa-private-key-pkcs8.pem", []string{"private key DSA:1024"}},
		{"mldsa44-both.pem", []string{"private key ML-DSA:44"}},
		{"ed448-public-key.pem", []string{"public key Ed448 (algorithm not supported by Go)", "spki sha256: "}},
		{"mlkem768-private-key.pem", []string{"private key ML-KEM:768 (algorithm not supported by Go)", "spki sha256: <n/a>"}},
		{"ec-params-and-key.pem", []string{"private key ECDSA:P-256"}},
	}
	for _, test := range tests {
		got, errs := Describe(styler, fixture(t, test.file))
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
