package codec

// Explaining valid objects that Go's crypto libraries can't parse or use, so they aren't mistaken for malformed ones.

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// ParseCertificateDER is x509.ParseCertificate, but if it fails because Go doesn't support the certificate's key algorithm or curve, the error says so.
func ParseCertificateDER(der []byte) (*x509.Certificate, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, explainUnsupportedKey("certificates", der, false, err)
	}
	return cert, nil
}

// ParseCertificateRequestDER is x509.ParseCertificateRequest, but if it fails because Go doesn't support the CSR's key algorithm or curve, the error says so.
func ParseCertificateRequestDER(der []byte) (*x509.CertificateRequest, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, explainUnsupportedKey("CSRs", der, true, err)
	}
	return csr, nil
}

// explainUnsupportedKey wraps err, from parsing a certificate or CSR (what) der, if der's key is one Go doesn't support
func explainUnsupportedKey(what string, der []byte, csr bool, err error) error {
	spkiDER, ok := rawSPKI(der, csr)
	if !ok {
		return err
	}
	var info spki
	if unmarshalAll(spkiDER, &info) != nil {
		return err
	}
	name, unsupported := keyAlgorithm(info.Algorithm, info.PublicKey.RightAlign(), nil)
	if unsupported == "" {
		return err
	}
	return fmt.Errorf("%s with %s keys: %s (%w)", what, name, unsupported, err)
}

// rawSPKI finds the SubjectPublicKeyInfo of a certificate (RFC 5280 4.1), or a CSR (RFC 2986 4), without parsing anything else
func rawSPKI(der []byte, csr bool) ([]byte, bool) {
	input := cryptobyte.String(der)
	var outer, info cryptobyte.String
	if !input.ReadASN1(&outer, cbasn1.SEQUENCE) || !outer.ReadASN1(&info, cbasn1.SEQUENCE) {
		return nil, false
	}
	skip := 5 // TBSCertificate: serialNumber, signature, issuer, validity, subject
	if csr {
		skip = 2 // CertificationRequestInfo: version, subject
	} else if !info.SkipOptionalASN1(cbasn1.Tag(0).ContextSpecific().Constructed()) { // version
		return nil, false
	}
	for range skip {
		var element cryptobyte.String
		var tag cbasn1.Tag
		if !info.ReadAnyASN1Element(&element, &tag) {
			return nil, false
		}
	}
	var spkiDER cryptobyte.String
	if !info.ReadASN1Element(&spkiDER, cbasn1.SEQUENCE) {
		return nil, false
	}
	return spkiDER, true
}

// Signature algorithms that crypto/x509 doesn't know, named like x509.SignatureAlgorithm.String()
var signatureAlgorithms = map[string]string{
	"1.3.101.113":             "Ed448",
	"2.16.840.1.101.3.4.3.9":  "ECDSA-SHA3-224",
	"2.16.840.1.101.3.4.3.10": "ECDSA-SHA3-256",
	"2.16.840.1.101.3.4.3.11": "ECDSA-SHA3-384",
	"2.16.840.1.101.3.4.3.12": "ECDSA-SHA3-512",
	"2.16.840.1.101.3.4.3.13": "SHA3-224-RSA",
	"2.16.840.1.101.3.4.3.14": "SHA3-256-RSA",
	"2.16.840.1.101.3.4.3.15": "SHA3-384-RSA",
	"2.16.840.1.101.3.4.3.16": "SHA3-512-RSA",
	"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
	"2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
	"2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
	"2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
	"2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
	"2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
	"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
	"2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
	"2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
	"2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
	"2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
	"2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
	"1.2.156.10197.1.501":     "SM2-SM3",
	"1.2.643.7.1.1.3.2":       "GOST-2012-256",
	"1.2.643.7.1.1.3.3":       "GOST-2012-512",
}

// SignatureAlgorithmName names the signature algorithm of a certificate or CRL, given its parsed algorithm and its raw DER.
// If crypto/x509 doesn't know the algorithm, it's named from the raw DER (else it's the OID), and supported is false.
func SignatureAlgorithmName(algo x509.SignatureAlgorithm, raw []byte) (name string, supported bool) {
	if algo != x509.UnknownSignatureAlgorithm {
		return algo.String(), true
	}
	var signed struct { // Certificate (RFC 5280 4.1) and CertificateList (5.1) are both this
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if unmarshalAll(raw, &signed) != nil {
		return "<unknown>", false
	}
	return oidName(signed.Algorithm.Algorithm, signatureAlgorithms), false
}
