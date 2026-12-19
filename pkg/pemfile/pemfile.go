// Package pemfile describes the PEM blocks in a file: certificates, keys, and the other things PEM is used for.
package pemfile

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/mt-inside/http-log/pkg/codec"
	"github.com/mt-inside/http-log/pkg/output"
)

// Describe renders each PEM block in data, in order, separated by blank lines.
// Certificates (including those in PKCS #7 / CMS structures) are rendered after the other blocks, grouped into chains,
// then CRLs (likewise), with their signatures checked if their issuer's certificate is in data.
//
// Blocks that can't be parsed are rendered as errors, which are also returned, and the rest are still rendered.
// Block types that aren't known are rendered as warnings, but aren't errors.
// It's an error for data to contain no PEM blocks.
func Describe(s output.TtyStyler, data []byte) (string, []error) {
	d := describer{s: s}

	n := 0
	for rest := data; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		n++
		if err := d.block(block); err != nil {
			err = fmt.Errorf("block %d (%s): %w", n, block.Type, err)
			d.errs = append(d.errs, err)
			d.emit(s.RenderErr(err.Error()) + "\n")
		}
	}
	if n == 0 {
		err := errors.New("input contains no PEM-encoded data")
		d.errs = append(d.errs, err)
		d.emit(s.RenderErr(err.Error()) + "\n")
	}

	for _, chain := range codec.GroupChains(d.certs) {
		d.emit(s.ServingCertChain(chain))
	}
	for _, crl := range d.crls {
		issuer, err := codec.CRLIssuer(crl, d.certs)
		d.emit(s.RevocationList(crl, issuer, err))
	}

	return d.out.String(), d.errs
}

type describer struct {
	s     output.TtyStyler
	out   strings.Builder
	errs  []error
	certs []*x509.Certificate    // Collected and rendered at the end, so they can be grouped into chains
	crls  []*x509.RevocationList // Collected and rendered after the certificates, so their signatures can be checked with any of them
}

// emit adds a rendered item to the output, separated from the previous one by a blank line
func (d *describer) emit(str string) {
	if d.out.Len() != 0 {
		d.out.WriteString("\n")
	}
	d.out.WriteString(str)
}

// block renders a block, or collects it to render later
func (d *describer) block(block *pem.Block) error {
	s := d.s

	switch block.Type {
	case "CERTIFICATE", "X509 CERTIFICATE":
		cert, err := codec.ParseCertificateDER(block.Bytes)
		if err != nil {
			return err
		}
		d.certs = append(d.certs, cert)

	case "TRUSTED CERTIFICATE":
		cert, trust, err := codec.ParseTrustedCertificate(block.Bytes)
		if err != nil {
			return err
		}
		d.certs = append(d.certs, cert)
		d.emit(s.TrustSettings(cert, trust))

	case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
		csr, err := codec.ParseCertificateRequestDER(block.Bytes)
		if err != nil {
			return err
		}
		d.emit(s.CertificateRequest(csr))

	case "PUBLIC KEY", "RSA PUBLIC KEY":
		key, err := codec.ParsePublicKeyBlock(block)
		if unsupported, ok := errors.AsType[*codec.UnsupportedKeyAlgorithmError](err); ok {
			d.emit(s.UnsupportedKey("public key", unsupported))
			return nil
		}
		if err != nil {
			return err
		}
		d.emit(s.Key("public key", key))

	case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY", "OPENSSH PRIVATE KEY", "ENCRYPTED PRIVATE KEY":
		key, err := codec.ParsePrivateKeyBlock(block)
		if encrypted, ok := errors.AsType[*codec.EncryptedPrivateKeyError](err); ok {
			d.emit(s.EncryptedPrivateKey(encrypted))
			return nil
		}
		if unsupported, ok := errors.AsType[*codec.UnsupportedKeyAlgorithmError](err); ok {
			d.emit(s.UnsupportedKey("private key", unsupported))
			return nil
		}
		if err != nil {
			return err
		}
		d.emit(s.Key("private key", key.Public()))

	case "X509 CRL":
		crl, err := x509.ParseRevocationList(block.Bytes)
		if err != nil {
			return err
		}
		d.crls = append(d.crls, crl)

	case "PKCS7", "CMS":
		p7, err := codec.ParsePKCS7(block.Bytes)
		if err != nil {
			return err
		}
		d.certs = append(d.certs, p7.Certificates...)
		d.crls = append(d.crls, p7.CRLs...)
		d.emit(s.PKCS7(p7))

	case "EC PARAMETERS":
		params, err := codec.ParseECParameters(block.Bytes)
		if err != nil {
			return err
		}
		d.emit(s.ECParameters(params))

	case "DH PARAMETERS", "X9.42 DH PARAMETERS", "DSA PARAMETERS":
		parse := map[string]func([]byte) (*codec.DomainParameters, error){
			"DH PARAMETERS":       codec.ParseDHParameters,
			"X9.42 DH PARAMETERS": codec.ParseX942DHParameters,
			"DSA PARAMETERS":      codec.ParseDSAParameters,
		}[block.Type]
		params, err := parse(block.Bytes)
		if err != nil {
			return err
		}
		d.emit(s.DomainParameters(params))

	default:
		d.emit(s.RenderWarn("Skipping unsupported PEM block type: "+block.Type) + "\n")
	}

	return nil
}
