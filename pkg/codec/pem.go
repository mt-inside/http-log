package codec

// Parsers for the contents of PEM blocks other than certificates and keys.

import (
	"bytes"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// ECParameters are an "EC PARAMETERS" block's: the curve a key uses.
type ECParameters struct {
	// Curve is the curve's name, else its OID. For explicit parameters, it's the named curve they match, else empty.
	Curve string
	// Explicit is whether the curve is given by its parameters, rather than named
	Explicit bool
	// FieldBits is the size of an explicit curve's field, else 0
	FieldBits int
}

var oidPrimeField = asn1.ObjectIdentifier{1, 2, 840, 10045, 1, 1}

// ParseECParameters parses an "EC PARAMETERS" block's contents: ECParameters (RFC 3279 2.3.5), a named curve's OID or a curve's explicit parameters.
func ParseECParameters(der []byte) (*ECParameters, error) {
	var oid asn1.ObjectIdentifier
	if unmarshalAll(der, &oid) == nil {
		return &ECParameters{Curve: oidName(oid, curves)}, nil
	}

	var explicit struct {
		Version int
		FieldID struct {
			FieldType  asn1.ObjectIdentifier
			Parameters asn1.RawValue
		}
		Curve    asn1.RawValue
		Base     []byte
		Order    *big.Int
		Cofactor *big.Int `asn1:"optional"`
	}
	if err := unmarshalAll(der, &explicit); err != nil {
		return nil, err
	}
	params := &ECParameters{Explicit: true}
	if !explicit.FieldID.FieldType.Equal(oidPrimeField) {
		return params, nil // Characteristic-two field
	}
	var prime *big.Int
	if err := unmarshalAll(explicit.FieldID.Parameters.FullBytes, &prime); err != nil {
		return nil, err
	}
	params.FieldBits = prime.BitLen()
	for _, c := range []elliptic.Curve{elliptic.P224(), elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		if c.Params().P.Cmp(prime) == 0 && c.Params().N.Cmp(explicit.Order) == 0 {
			params.Curve = c.Params().Name
		}
	}
	return params, nil
}

// DomainParameters are finite-field DH or DSA domain parameters.
type DomainParameters struct {
	// Algorithm is "DH" (PKCS #3), "DH:X9.42" (RFC 3279 2.3.3), or "DSA" (RFC 3279 2.3.2)
	Algorithm string
	P, G      *big.Int
	// Q is the subgroup order, which PKCS #3 DH parameters don't have (nil)
	Q *big.Int
}

// ParseDHParameters parses a "DH PARAMETERS" block's contents: PKCS #3's DHParameter
func ParseDHParameters(der []byte) (*DomainParameters, error) {
	var p struct {
		P, G               *big.Int
		PrivateValueLength int `asn1:"optional"`
	}
	if err := unmarshalAll(der, &p); err != nil {
		return nil, err
	}
	return checkDomainParameters(&DomainParameters{Algorithm: "DH", P: p.P, G: p.G})
}

// ParseX942DHParameters parses an "X9.42 DH PARAMETERS" block's contents: RFC 3279's DomainParameters
func ParseX942DHParameters(der []byte) (*DomainParameters, error) {
	var p struct {
		P, G, Q         *big.Int
		J               *big.Int      `asn1:"optional"`
		ValidationParms asn1.RawValue `asn1:"optional"`
	}
	if err := unmarshalAll(der, &p); err != nil {
		return nil, err
	}
	return checkDomainParameters(&DomainParameters{Algorithm: "DH:X9.42", P: p.P, G: p.G, Q: p.Q})
}

// ParseDSAParameters parses a "DSA PARAMETERS" block's contents: RFC 3279's Dss-Parms
func ParseDSAParameters(der []byte) (*DomainParameters, error) {
	var p dsaParameters
	if err := unmarshalAll(der, &p); err != nil {
		return nil, err
	}
	return checkDomainParameters(&DomainParameters{Algorithm: "DSA", P: p.P, G: p.G, Q: p.Q})
}

func checkDomainParameters(p *DomainParameters) (*DomainParameters, error) {
	if p.P.Sign() <= 0 || p.G.Sign() <= 0 || (p.Q != nil && p.Q.Sign() <= 0) {
		return nil, errors.New("domain parameters aren't positive")
	}
	return p, nil
}

// TrustSettings are OpenSSL's trust settings for a certificate (its X509_CERT_AUX), from a "TRUSTED CERTIFICATE" block.
type TrustSettings struct {
	// Trusted and Rejected are purposes, named like OpenSSL (eg "serverAuth"), else as OIDs
	Trusted, Rejected []string
	Alias             string
	KeyID             []byte
}

// Purposes in trust settings, which are extended key usages, named like OpenSSL
var trustPurposes = map[string]string{
	"1.3.6.1.5.5.7.3.1": "serverAuth",
	"1.3.6.1.5.5.7.3.2": "clientAuth",
	"1.3.6.1.5.5.7.3.3": "codeSigning",
	"1.3.6.1.5.5.7.3.4": "emailProtection",
	"1.3.6.1.5.5.7.3.8": "timeStamping",
	"1.3.6.1.5.5.7.3.9": "OCSPSigning",
	"2.5.29.37.0":       "anyExtendedKeyUsage",
}

// ParseTrustedCertificate parses a "TRUSTED CERTIFICATE" block's contents: a certificate, optionally followed by OpenSSL's trust settings (nil if absent).
func ParseTrustedCertificate(der []byte) (*x509.Certificate, *TrustSettings, error) {
	var raw asn1.RawValue
	rest, err := asn1.Unmarshal(der, &raw)
	if err != nil {
		return nil, nil, err
	}
	cert, err := ParseCertificateDER(raw.FullBytes)
	if err != nil {
		return nil, nil, err
	}
	if len(rest) == 0 {
		return cert, nil, nil
	}

	var aux struct { // X509_CERT_AUX, from OpenSSL's crypto/x509/x_x509a.c
		Trust  []asn1.ObjectIdentifier `asn1:"optional"`
		Reject []asn1.ObjectIdentifier `asn1:"optional,tag:0"`
		Alias  string                  `asn1:"optional,utf8"`
		KeyID  []byte                  `asn1:"optional"`
		Other  asn1.RawValue           `asn1:"optional,tag:1"`
	}
	if err := unmarshalAll(rest, &aux); err != nil {
		return nil, nil, fmt.Errorf("invalid trust settings: %w", err)
	}
	names := func(oids []asn1.ObjectIdentifier) (ret []string) {
		for _, oid := range oids {
			ret = append(ret, oidName(oid, trustPurposes))
		}
		return
	}
	return cert, &TrustSettings{Trusted: names(aux.Trust), Rejected: names(aux.Reject), Alias: aux.Alias, KeyID: aux.KeyID}, nil
}

// CRLIssuer finds crl's issuer in certs: a cert whose subject is crl's issuer, and whose key verifies crl's signature.
// If certs has the issuer's name but none verify the signature, it returns the first with the name, and the error. If none have the name, it returns nil, nil.
func CRLIssuer(crl *x509.RevocationList, certs []*x509.Certificate) (*x509.Certificate, error) {
	var first *x509.Certificate
	var firstErr error
	for _, cert := range certs {
		if !bytes.Equal(cert.RawSubject, crl.RawIssuer) {
			continue
		}
		err := crl.CheckSignatureFrom(cert)
		if err == nil {
			return cert, nil
		}
		if first == nil {
			first, firstErr = cert, err
		}
	}
	return first, firstErr
}

// PKCS7 is a PKCS #7 / CMS ContentInfo (RFC 5652), from a "PKCS7" or "CMS" block. Only signed data's contents are parsed, and its signatures aren't verified.
type PKCS7 struct {
	// ContentType is eg "signed data", else the OID
	ContentType string
	// SignedData is whether it's signed data, whose contents are parsed into the remaining fields
	SignedData bool

	Certificates      []*x509.Certificate
	OtherCertificates int // Certificates that aren't X.509, eg attribute certificates, which aren't parsed
	CRLs              []*x509.RevocationList
	OtherCRLs         int // Revocation info that isn't a CRL, eg OCSP responses, which isn't parsed
	Signers           int
	// EncapsulatedContentType is the signed content's type, eg "data"
	EncapsulatedContentType string
	// Detached is whether the signed content is absent: it is for certs-only bundles, and detached signatures
	Detached bool
}

// CMS content types (RFC 5652, RFC 3161)
var cmsContentTypes = map[string]string{
	"1.2.840.113549.1.7.1":       "data",
	"1.2.840.113549.1.7.2":       "signed data",
	"1.2.840.113549.1.7.3":       "enveloped data",
	"1.2.840.113549.1.7.4":       "signed and enveloped data",
	"1.2.840.113549.1.7.5":       "digested data",
	"1.2.840.113549.1.7.6":       "encrypted data",
	"1.2.840.113549.1.9.16.1.2":  "authenticated data",
	"1.2.840.113549.1.9.16.1.4":  "timestamp token info",
	"1.2.840.113549.1.9.16.1.9":  "compressed data",
	"1.2.840.113549.1.9.16.1.23": "authenticated enveloped data",
}

var oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}

// ErrBER is returned for BER's indefinite-length encoding. It's valid, but this parser (cryptobyte) reads only DER.
var ErrBER = errors.New("BER indefinite-length encoding is valid, but this parser only reads DER; convert it, eg with openssl cms -cmsout -inform PEM -outform PEM")

// readASN1 reads an element of type tag from s into out, naming it what in any error
func readASN1(s, out *cryptobyte.String, tag cbasn1.Tag, what string) error {
	if s.ReadASN1(out, tag) {
		return nil
	}
	if len(*s) >= 2 && (*s)[1] == 0x80 {
		return ErrBER
	}
	return fmt.Errorf("malformed %s", what)
}

// readOptionalASN1 is readASN1 for an optional element
func readOptionalASN1(s, out *cryptobyte.String, tag cbasn1.Tag, what string) error {
	if !s.PeekASN1Tag(tag) {
		*out = nil
		return nil
	}
	return readASN1(s, out, tag, what)
}

// ParsePKCS7 parses a "PKCS7" or "CMS" block's contents.
func ParsePKCS7(der []byte) (*PKCS7, error) {
	input := cryptobyte.String(der)
	var contentInfo cryptobyte.String
	if err := readASN1(&input, &contentInfo, cbasn1.SEQUENCE, "ContentInfo"); err != nil {
		return nil, err
	}
	if !input.Empty() {
		return nil, errors.New("trailing data after ContentInfo")
	}
	var contentType asn1.ObjectIdentifier
	if !contentInfo.ReadASN1ObjectIdentifier(&contentType) {
		return nil, errors.New("malformed content type")
	}
	p := &PKCS7{ContentType: oidName(contentType, cmsContentTypes)}
	if !contentType.Equal(oidSignedData) {
		return p, nil
	}
	p.SignedData = true

	var content, signedData, digestAlgorithms, encap, certs, crls, signers cryptobyte.String
	var version int64
	if err := readASN1(&contentInfo, &content, cbasn1.Tag(0).ContextSpecific().Constructed(), "content"); err != nil {
		return nil, err
	}
	if err := readASN1(&content, &signedData, cbasn1.SEQUENCE, "SignedData"); err != nil {
		return nil, err
	}
	if !signedData.ReadASN1Integer(&version) {
		return nil, errors.New("malformed SignedData version")
	}
	if err := readASN1(&signedData, &digestAlgorithms, cbasn1.SET, "digest algorithms"); err != nil {
		return nil, err
	}
	if err := readASN1(&signedData, &encap, cbasn1.SEQUENCE, "encapsulated content"); err != nil {
		return nil, err
	}
	var encapType asn1.ObjectIdentifier
	if !encap.ReadASN1ObjectIdentifier(&encapType) {
		return nil, errors.New("malformed encapsulated content type")
	}
	p.EncapsulatedContentType = oidName(encapType, cmsContentTypes)
	p.Detached = encap.Empty()

	if err := readOptionalASN1(&signedData, &certs, cbasn1.Tag(0).ContextSpecific().Constructed(), "certificates"); err != nil {
		return nil, err
	}
	for i := 0; !certs.Empty(); i++ {
		var cert cryptobyte.String
		var tag cbasn1.Tag
		if !certs.ReadAnyASN1Element(&cert, &tag) {
			return nil, fmt.Errorf("malformed certificate %d", i)
		}
		if tag != cbasn1.SEQUENCE { // Not an X.509 certificate, but one of the other CertificateChoices
			p.OtherCertificates++
			continue
		}
		c, err := ParseCertificateDER(cert)
		if err != nil {
			return nil, fmt.Errorf("certificate %d: %w", i, err)
		}
		p.Certificates = append(p.Certificates, c)
	}

	if err := readOptionalASN1(&signedData, &crls, cbasn1.Tag(1).ContextSpecific().Constructed(), "CRLs"); err != nil {
		return nil, err
	}
	for i := 0; !crls.Empty(); i++ {
		var crl cryptobyte.String
		var tag cbasn1.Tag
		if !crls.ReadAnyASN1Element(&crl, &tag) {
			return nil, fmt.Errorf("malformed CRL %d", i)
		}
		if tag != cbasn1.SEQUENCE { // Not a CRL, but another RevocationInfoChoice
			p.OtherCRLs++
			continue
		}
		c, err := x509.ParseRevocationList(crl)
		if err != nil {
			return nil, fmt.Errorf("CRL %d: %w", i, err)
		}
		p.CRLs = append(p.CRLs, c)
	}

	if err := readASN1(&signedData, &signers, cbasn1.SET, "signer infos"); err != nil {
		return nil, err
	}
	for !signers.Empty() {
		var signer cryptobyte.String
		if !signers.ReadASN1(&signer, cbasn1.SEQUENCE) {
			return nil, fmt.Errorf("malformed signer info %d", p.Signers)
		}
		p.Signers++
	}

	return p, nil
}
