package codec

// Parsers for the contents of PEM blocks other than certificates and keys.

import (
	"crypto/elliptic"
	"encoding/asn1"
	"errors"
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
