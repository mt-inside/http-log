package codec

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

func ParsePublicKey(key []byte) (crypto.PublicKey, error) {
	var err error

	var block *pem.Block
	if block, _ = pem.Decode(key); block == nil {
		return nil, errors.New("file does not contain PEM-encoded data")
	}

	var parsedKey interface{}
	if parsedKey, err = x509.ParsePKIXPublicKey(block.Bytes); err != nil {
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			parsedKey = cert.PublicKey
		} else {
			return nil, err
		}
	}

	return parsedKey, nil
}

func ParseCertificateRequest(bytes []byte) (*x509.CertificateRequest, error) {
	var err error

	var block *pem.Block
	if block, _ = pem.Decode(bytes); block == nil {
		return nil, errors.New("file does not contain PEM-encoded data")
	}

	if cert, err := x509.ParseCertificateRequest(block.Bytes); err == nil {
		return cert, nil
	}
	return nil, err
}

func ParseCertificate(bytes []byte) (*x509.Certificate, error) {
	var err error

	var block *pem.Block
	if block, _ = pem.Decode(bytes); block == nil {
		return nil, errors.New("file does not contain PEM-encoded data")
	}

	if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
		return cert, nil
	}
	return nil, err
}

func ParseCertificates(bytes []byte) ([]*x509.Certificate, error) {
	rest := bytes
	var certs []*x509.Certificate
	var block *pem.Block
	for len(rest) != 0 {
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, errors.New("file contains non PEM data")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}

	return certs, nil
}

// IssuedBy reports whether child was signed by parent: child's issuer name matches parent's subject, and parent's key verifies child's signature.
// CA basic constraints, key usage, and validity periods are deliberately not checked; this establishes the relationship, not that the chain is valid.
func IssuedBy(child, parent *x509.Certificate) bool {
	if child == parent || !bytes.Equal(child.RawIssuer, parent.RawSubject) {
		return false
	}
	return parent.CheckSignature(child.SignatureAlgorithm, child.RawTBSCertificate, child.Signature) == nil
}

// GroupChains groups an unordered bag of certs (eg the contents of a PEM bundle) into leaf-first chains.
// A leaf is any cert that didn't issue another cert in the set; each chain is walked up from its leaf via IssuedBy.
// Intermediates shared by several leaves appear in each of their chains. Chains are returned in input order of their leaves.
// If every cert issued another (ie they form a cycle, eg cross-signed CAs), the input is returned as a single chain, in input order.
func GroupChains(certs []*x509.Certificate) [][]*x509.Certificate {
	isIssuer := make(map[*x509.Certificate]bool)
	for _, child := range certs {
		for _, parent := range certs {
			if IssuedBy(child, parent) {
				isIssuer[parent] = true
			}
		}
	}

	var chains [][]*x509.Certificate
	for _, leaf := range certs {
		if isIssuer[leaf] {
			continue
		}
		chain := []*x509.Certificate{leaf}
		seen := map[*x509.Certificate]bool{leaf: true}
		for cur := leaf; ; {
			var next *x509.Certificate
			for _, cand := range certs {
				if !seen[cand] && IssuedBy(cur, cand) {
					next = cand
					break
				}
			}
			if next == nil {
				break
			}
			chain = append(chain, next)
			seen[next] = true
			cur = next
		}
		chains = append(chains, chain)
	}

	if len(chains) == 0 && len(certs) != 0 {
		chains = append(chains, certs)
	}

	return chains
}

func HeadFromCertificate(cert *tls.Certificate) *x509.Certificate {
	c, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		// Assume that if we have the bytes in a tls.Certificate struct that they parse, might not be true
		panic(fmt.Errorf("cert doesn't parse: %w", err))
	}
	return c
}

func ChainFromCertificate(tlsCert *tls.Certificate) (x509Certs []*x509.Certificate) {
	for _, tlsBytes := range tlsCert.Certificate {
		x509Cert, err := x509.ParseCertificate(tlsBytes)
		if err != nil {
			// Assume that if we have the bytes in a tls.Certificate struct that they parse, might not be true
			panic(fmt.Errorf("cert doesn't parse: %w", err))
		}
		x509Certs = append(x509Certs, x509Cert)
	}
	return
}
