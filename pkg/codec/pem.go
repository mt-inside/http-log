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
	cert, err := x509.ParseCertificate(raw.FullBytes)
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
