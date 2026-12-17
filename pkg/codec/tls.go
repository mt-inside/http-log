package codec

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
)

func ParsePublicKey(key []byte) (crypto.PublicKey, error) {
	var err error

	var block *pem.Block
	if block, _ = pem.Decode(key); block == nil {
		return nil, errors.New("file does not contain PEM-encoded data")
	}

	var parsedKey any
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

// rsaHandshakeSignatureSchemes are the RSA signature schemes, with the smallest modulus (in bytes) that can make each. Same order as crypto/tls.
var rsaHandshakeSignatureSchemes = []struct {
	scheme          tls.SignatureScheme
	minModulusBytes int
}{
	{tls.PSSWithSHA256, crypto.SHA256.Size()*2 + 2}, // PSS with salt length == hash length: emLen >= hLen + sLen + 2
	{tls.PSSWithSHA384, crypto.SHA384.Size()*2 + 2},
	{tls.PSSWithSHA512, crypto.SHA512.Size()*2 + 2},
	{tls.PKCS1WithSHA256, 19 + crypto.SHA256.Size() + 11}, // PKCS #1 v1.5: emLen >= len(DigestInfo prefix) + hLen + 11
	{tls.PKCS1WithSHA384, 19 + crypto.SHA384.Size() + 11},
	{tls.PKCS1WithSHA512, 19 + crypto.SHA512.Size() + 11},
}

// HandshakeSignatureSchemes returns the signature schemes that a key like pub can make TLS handshake signatures with (CertificateVerify, and TLS 1.2's ServerKeyExchange), at TLS version vers.
// It mirrors crypto/tls's rules: TLS 1.3 has no PKCS #1 v1.5 handshake signatures, and binds ECDSA to the key's curve (RFC 8446 4.2.3); ML-DSA is TLS 1.3-only; and SHA-1 isn't used (Go 1.25+).
// Returns nil before TLS 1.2, which had no signature_algorithms negotiation, and for key types TLS can't sign with.
func HandshakeSignatureSchemes(vers uint16, pub crypto.PublicKey) []tls.SignatureScheme {
	if vers < tls.VersionTLS12 {
		return nil
	}
	tls13 := vers >= tls.VersionTLS13

	switch pub := pub.(type) {
	case *rsa.PublicKey:
		var schemes []tls.SignatureScheme
		for _, s := range rsaHandshakeSignatureSchemes {
			isPKCS1 := s.scheme == tls.PKCS1WithSHA256 || s.scheme == tls.PKCS1WithSHA384 || s.scheme == tls.PKCS1WithSHA512
			if pub.Size() >= s.minModulusBytes && (!tls13 || !isPKCS1) {
				schemes = append(schemes, s.scheme)
			}
		}
		return schemes
	case *ecdsa.PublicKey:
		if !tls13 {
			// In TLS 1.2, ECDSA schemes aren't bound to a curve; the scheme only determines the hash
			return []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.ECDSAWithP384AndSHA384, tls.ECDSAWithP521AndSHA512}
		}
		switch pub.Curve {
		case elliptic.P256():
			return []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256}
		case elliptic.P384():
			return []tls.SignatureScheme{tls.ECDSAWithP384AndSHA384}
		case elliptic.P521():
			return []tls.SignatureScheme{tls.ECDSAWithP521AndSHA512}
		}
	case ed25519.PublicKey:
		return []tls.SignatureScheme{tls.Ed25519}
	case *mldsa.PublicKey:
		if !tls13 {
			return nil
		}
		switch pub.Parameters() {
		case mldsa.MLDSA44():
			return []tls.SignatureScheme{tls.MLDSA44}
		case mldsa.MLDSA65():
			return []tls.SignatureScheme{tls.MLDSA65}
		case mldsa.MLDSA87():
			return []tls.SignatureScheme{tls.MLDSA87}
		}
	}
	return nil
}

// InferHandshakeSignatureScheme returns the scheme a Go peer signing with a key like pub would choose, given the other side's signature_algorithms (peerOffered, in its preference order): the first one that the key can make.
// ok is false if there isn't one, in which case the handshake would have failed.
func InferHandshakeSignatureScheme(vers uint16, pub crypto.PublicKey, peerOffered []tls.SignatureScheme) (scheme tls.SignatureScheme, ok bool) {
	candidates := HandshakeSignatureSchemes(vers, pub)
	for _, s := range peerOffered {
		if slices.Contains(candidates, s) {
			return s, true
		}
	}
	return 0, false
}

// IsTLS13CipherSuite reports whether id is a TLS 1.3 cipher suite (RFC 8446 B.4: they're all 0x13XX), which only name the AEAD and HKDF hash, rather than a TLS 1.2 one, which also names the key exchange and authentication
func IsTLS13CipherSuite(id uint16) bool {
	return id>>8 == 0x13
}
