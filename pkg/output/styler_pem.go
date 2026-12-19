package output

// Renderers for the contents of PEM blocks other than certificates and keys.

import (
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/mt-inside/http-log/pkg/codec"
)

// minFiniteFieldBits is the smallest DH or DSA prime that's considered strong enough (NIST SP 800-57: 2048 bits for 112-bit security)
const minFiniteFieldBits = 2048

// ECParameters renders the curve an "EC PARAMETERS" block names or describes
func (s TtyStyler) ECParameters(p *codec.ECParameters) string {
	switch {
	case !p.Explicit:
		return fmt.Sprintf("EC parameters %s\n", s.Noun(p.Curve))
	case p.Curve != "":
		return fmt.Sprintf("EC parameters %s (explicit)\n", s.Noun(p.Curve))
	case p.FieldBits != 0:
		return fmt.Sprintf("EC parameters %s (explicit, %s-bit prime field)\n", s.Info("<unknown curve>"), s.Number(p.FieldBits))
	default:
		return fmt.Sprintf("EC parameters %s (explicit, characteristic-two field)\n", s.Info("<unknown curve>"))
	}
}

// DomainParameters renders DH or DSA domain parameters' sizes, warning of primes that are too small
func (s TtyStyler) DomainParameters(p *codec.DomainParameters) string {
	bits := p.P.BitLen()
	prime := s.Number(bits)
	if bits < minFiniteFieldBits {
		prime = s.Warn(bits)
	}
	str := fmt.Sprintf("%s parameters: prime %s bits", s.Noun(p.Algorithm), prime)
	if p.Q != nil {
		str += fmt.Sprintf(", subgroup %s bits", s.Number(p.Q.BitLen()))
	} else {
		str += fmt.Sprintf(", generator %s", s.Number(p.G)) // Small, eg 2; X9.42 and DSA's are as big as the prime, so aren't shown
	}
	return str + "\n"
}

// TrustSettings renders OpenSSL's trust settings for cert
func (s TtyStyler) TrustSettings(cert *x509.Certificate, t *codec.TrustSettings) string {
	var b IndentingBuilder

	b.Printf("OpenSSL trust settings for %s", s.Addr(cert.Subject.String()))
	b.NewLine()
	b.Indent()

	if t == nil {
		b.Line(s.Info("<none>"))
	} else {
		if t.Alias != "" {
			b.Linef("alias: %s", s.Noun(t.Alias))
		}
		b.Linef("trusted for: %s", s.ListFull(t.Trusted, OkStyle))
		b.Linef("rejected for: %s", s.ListFull(t.Rejected, FailStyle))
		if len(t.KeyID) != 0 {
			b.Linef("key id: %s", s.Bright(hex.EncodeToString(t.KeyID)))
		}
	}

	b.Dedent()

	return b.String()
}

// maxRevokedShown is how many of a CRL's revoked certificates are listed
const maxRevokedShown = 10

// CRL reason codes (RFC 5280 5.3.1). 0, unspecified, isn't shown: Go can't tell it from absent.
var crlReasons = map[int]string{
	1:  "key compromise",
	2:  "CA compromise",
	3:  "affiliation changed",
	4:  "superseded",
	5:  "cessation of operation",
	6:  "certificate hold",
	8:  "remove from CRL",
	9:  "privilege withdrawn",
	10: "AA compromise",
}

// RevocationList renders a CRL. issuer is its issuer's certificate, if known (see codec.CRLIssuer), and sigErr the result of checking the CRL's signature with it.
func (s TtyStyler) RevocationList(crl *x509.RevocationList, issuer *x509.Certificate, sigErr error) string {
	var b IndentingBuilder

	next := s.Info("<none>")
	if !crl.NextUpdate.IsZero() {
		next = s.TimeOkExpired(crl.NextUpdate, false)
	}
	number := s.Info("<none>")
	if crl.Number != nil {
		number = s.Number(crl.Number)
	}
	b.Printf("CRL [%s -> %s] %s number %s sig %s",
		s.TimeOkExpired(crl.ThisUpdate, true), next, s.Addr(crl.Issuer.String()), number, s.SignatureAlgorithm(crl.SignatureAlgorithm, crl.Raw))
	b.NewLine()
	b.Indent()

	switch {
	case issuer == nil:
		b.Linef("signature: %s", s.Info("issuer's certificate not in input, so not checked"))
	case errors.Is(sigErr, x509.ErrUnsupportedAlgorithm): // The CRL's signature algorithm, or the issuer's key
		b.Linef("signature: %s", s.Warn("can't be checked with "+issuer.Subject.String()+"'s key: algorithm "+codec.NotSupportedByGo))
	case sigErr != nil:
		b.Linef("signature: %s", s.Fail("doesn't verify with "+issuer.Subject.String()+"'s key: "+sigErr.Error()))
	default:
		b.Linef("signature: %s with %s's key", s.Ok("verified"), s.Addr(issuer.Subject.String()))
	}

	b.Linef("revoked: %s", s.Number(len(crl.RevokedCertificateEntries)))
	b.Indent()
	for i, e := range crl.RevokedCertificateEntries {
		if i == maxRevokedShown {
			b.Line(s.Info(fmt.Sprintf("...and %d more", len(crl.RevokedCertificateEntries)-maxRevokedShown)))
			break
		}
		b.Tabs()
		b.Printf("%s at %s", s.Bright(strings.ToUpper(e.SerialNumber.Text(16))), s.Noun(e.RevocationTime.UTC().Format(dateTimeFmt)))
		if reason, ok := crlReasons[e.ReasonCode]; ok {
			b.Printf(": %s", s.Warn(reason))
		}
		b.NewLine()
	}
	b.Dedent()

	b.Dedent()

	return b.String()
}

// PKCS7 renders a PKCS #7 / CMS structure's summary. Its certificates and CRLs aren't rendered here.
func (s TtyStyler) PKCS7(p *codec.PKCS7) string {
	if !p.SignedData {
		return fmt.Sprintf("PKCS#7/CMS %s (%s)\n", s.Noun(p.ContentType), s.Info("contents not described"))
	}

	var b IndentingBuilder

	b.Printf("PKCS#7/CMS %s", s.Noun(p.ContentType))
	if p.Signers == 0 && p.Detached {
		b.Printf(" (%s)", s.Info("certificates and CRLs only"))
	}
	b.NewLine()
	b.Indent()

	other := func(n int, what string) string {
		if n == 0 {
			return ""
		}
		return fmt.Sprintf(" (and %s %s, not described)", s.Number(n), what)
	}
	b.Linef("certificates: %s%s", s.Number(len(p.Certificates)), other(p.OtherCertificates, "non-X.509"))
	b.Linef("CRLs: %s%s", s.Number(len(p.CRLs)), other(p.OtherCRLs, "other revocation info"))
	if p.Signers != 0 || !p.Detached {
		b.Linef("signers: %s (%s)", s.Number(p.Signers), s.Info("signatures not verified"))
		detached := "encapsulated"
		if p.Detached {
			detached = "detached"
		}
		b.Linef("content: %s, %s", s.Noun(p.EncapsulatedContentType), detached)
	}

	b.Dedent()

	return b.String()
}
