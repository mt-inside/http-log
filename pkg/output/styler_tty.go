package output

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/logrusorgru/aurora/v4"

	"github.com/mt-inside/http-log/pkg/codec"
	"github.com/mt-inside/http-log/pkg/utils"
)

type TtyStyler struct {
	au *aurora.Aurora
}

const (
	printWidth = 80

	// All times are printed in UTC, with a Z suffix to make that obvious
	dateTimeFmt = "2006-01-02 15:04:05Z"
	timeFmt     = "15:04:05Z"

	InfoStyle aurora.Color = aurora.BlackFg | aurora.BrightFg
	FailStyle aurora.Color = aurora.RedFg
	OkStyle   aurora.Color = aurora.GreenFg
	WarnStyle aurora.Color = aurora.YellowFg

	AddrStyle     aurora.Color = aurora.BlueFg
	VerbStyle     aurora.Color = aurora.MagentaFg
	NounStyle     aurora.Color = aurora.CyanFg
	NumberStyle   aurora.Color = aurora.CyanFg
	DurationStyle aurora.Color = aurora.BlueFg
	BrightStyle   aurora.Color = aurora.WhiteFg | aurora.BrightFg
)

func NewTtyStyler(au *aurora.Aurora) TtyStyler {
	return TtyStyler{
		au: au,
	}
}

func (s TtyStyler) Info(v any) string {
	if len(fmt.Sprint(v)) == 0 {
		return s.Info("<none>")
	}
	return s.au.Colorize(v, InfoStyle).String()
}
func (s TtyStyler) Fail(v any) string {
	if len(fmt.Sprint(v)) == 0 {
		return s.Info("<none>")
	}
	return s.au.Colorize(v, FailStyle).String()
}
func (s TtyStyler) Ok(v any) string {
	if len(fmt.Sprint(v)) == 0 {
		return s.Info("<none>")
	}
	return s.au.Colorize(v, OkStyle).String()
}
func (s TtyStyler) Warn(v any) string {
	if len(fmt.Sprint(v)) == 0 {
		return s.Info("<none>")
	}
	return s.au.Colorize(v, WarnStyle).String()
}
func (s TtyStyler) Addr(v any) string {
	if len(fmt.Sprint(v)) == 0 {
		return s.Info("<none>")
	}
	return s.au.Colorize(v, AddrStyle).String()
}
func (s TtyStyler) Verb(v any) string {
	if len(fmt.Sprint(v)) == 0 {
		return s.Info("<none>")
	}
	return s.au.Colorize(v, VerbStyle).String()
}
func (s TtyStyler) Noun(v any) string {
	if len(fmt.Sprint(v)) == 0 {
		return s.Info("<none>")
	}
	return s.au.Colorize(v, NounStyle).String()
}
func (s TtyStyler) Number(v any) string {
	if len(fmt.Sprint(v)) == 0 {
		return s.Info("<none>")
	}
	return s.au.Colorize(v, NumberStyle).String()
}
func (s TtyStyler) Duration(v time.Duration) string {
	return s.au.Colorize(v, DurationStyle).String()
}
func (s TtyStyler) Bright(v any) string {
	if len(fmt.Sprint(v)) == 0 {
		return s.Info("<none>")
	}
	return s.au.Colorize(v, BrightStyle).String()
}

func (s TtyStyler) RenderOk(msg string) string {
	return fmt.Sprintf("%s %s", s.Ok("Ok"), msg)
}
func (s TtyStyler) RenderInfo(msg string) string {
	return fmt.Sprintf("%s %s", s.Info("Info"), msg)
}
func (s TtyStyler) RenderWarn(msg string) string {
	return fmt.Sprintf("%s %s", s.Warn("Warning"), msg)
}
func (s TtyStyler) RenderErr(msg string) string {
	return fmt.Sprintf("%s %s", s.Fail("Error"), msg)
}

func (s TtyStyler) Banner(msg string) string {
	return fmt.Sprintf("\n== %s ==\n\n", s.Bright(msg))
}

// Url renders a URL, redacting any password
func (s TtyStyler) Url(u *url.URL) string {
	var b strings.Builder

	if u.Scheme != "" {
		b.WriteString(s.Verb(u.Scheme))
		b.WriteString(":")
	}

	// Opaque URLs (eg mailto:bob@example.com) have no authority or path
	if u.Opaque != "" {
		b.WriteString(s.Noun(u.Opaque))
		return b.String()
	}

	if u.Scheme != "" || u.Host != "" || u.User != nil {
		b.WriteString("//")
	}

	if u.User != nil {
		b.WriteString(s.Noun(u.User.Username()))
		if _, ok := u.User.Password(); ok {
			b.WriteString(":")
			b.WriteString(s.Info("xxxxx"))
		}
		b.WriteString("@")
	}

	if u.Host != "" { // Noun() would render "<none>"
		b.WriteString(s.Noun(u.Host))
	}

	b.WriteString(s.UrlPath(u))

	return b.String()
}

func (s TtyStyler) UrlPath(u *url.URL) string {
	var b strings.Builder

	// TODO: should probably use the unescaped versions of these, ie u.Path, url.UnescapeQuery(u.RawQuery), u.Fragment
	if len(u.EscapedPath()) > 0 {
		b.WriteString(s.Addr(u.EscapedPath()))
	} else {
		b.WriteString(s.Addr("/"))
	}

	if len(u.RawQuery) > 0 {
		b.WriteString("?")
		b.WriteString(s.Verb(u.RawQuery))
	}

	if len(u.EscapedFragment()) > 0 {
		b.WriteString("#")
		b.WriteString(s.Addr(u.EscapedFragment()))
	}

	return b.String()
}
func (s TtyStyler) PathElements(path, query, fragment string) string {
	var b strings.Builder

	if len(path) > 0 {
		b.WriteString(s.Addr(path))
	} else {
		b.WriteString(s.Addr("/"))
	}

	if len(query) > 0 {
		b.WriteString("?")
		b.WriteString(s.Verb(query))
	}

	if len(fragment) > 0 {
		b.WriteString("#")
		b.WriteString(s.Addr(fragment))
	}

	return b.String()
}

type TimestampType uint32

const (
	TimestampNone TimestampType = iota
	TimestampAbsolute
	TimestampRelative
)

func (s TtyStyler) Timestamp(t time.Time, tsType TimestampType, start *time.Time) string {
	switch tsType {
	case TimestampNone:
		return ""
	case TimestampAbsolute:
		return s.Info(t.UTC().Format(timeFmt) + " ")
	case TimestampRelative:
		// Seconds, to 1µs, without a unit (flag help should say). The width varies past 10s; that's fine
		return s.Info(fmt.Sprintf("%.6f ", t.Sub(*start).Seconds()))
	default:
		panic("bottom")
	}
}

func (s TtyStyler) TimeOkExpired(t time.Time, start bool) string {
	str := t.UTC().Format(dateTimeFmt)
	if start {
		if t.After(time.Now()) {
			return s.Fail(str)
		} else {
			return s.Ok(str)
		}
	} else {
		switch {
		case t.Before(time.Now()):
			return s.Fail(str)
		case t.Before(time.Now().Add(240 * time.Hour)):
			return s.Warn(str)
		default:
			return s.Ok(str)
		}
	}
}

func (s TtyStyler) YesNo(test bool) string {
	if test {
		return s.Ok("yes")
	}
	return s.Fail("no")
}
func (s TtyStyler) YesInfo(test bool) string {
	if test {
		return s.Ok("yes")
	}
	return s.Info("no")
}
func (s TtyStyler) YesError(err error) string {
	if err == nil {
		return s.Ok("yes")
	}
	return s.Fail("no: " + err.Error())
}
func (s TtyStyler) YesErrorWarning(err error, warning bool) string {
	if err == nil {
		return s.Ok("yes")
	}
	if warning {
		return s.Warn("no: " + err.Error())
	}
	return s.Fail("no: " + err.Error())
}

// TODO: fix: if str is styled, this chops off the styling end escape codes. Should panic if called with an styled string (search for the escape char). Really you want a diff type for styled strings to enforce this at compile time
// TODO: ofc all this Truncate (and printlen in List and Map) stuff is bollocks. You don't know what other chars/indent are on that line. Should be rendering everything into the indenter, which should (at final print time) chop every resulting line to a given width (ideally reading the terminal's width)
// - have a global --no-truncate option that applies here, to lists, etc (styler should be constructed over it).
func (s TtyStyler) Truncate(str string) string {
	l := len(str)
	if l > printWidth {
		return str[:printWidth] + "..."
	}
	return str
}

func (s TtyStyler) List(ins []string, style aurora.Color) string {
	if len(ins) == 0 {
		return s.au.Colorize("<none>", InfoStyle).String()
	}

	var b strings.Builder
	printLen := 0

	for i, in := range ins {
		newPrintLen := printLen + len(in) // without the escape sequences
		if newPrintLen > printWidth {
			b.WriteString(s.au.Colorize(in[:printWidth-printLen], style).String())
			b.WriteString("...")
			break
		}
		b.WriteString(s.au.Colorize(in, style).String())

		if i != len(ins)-1 {
			newPrintLen += len(", ")
			if newPrintLen > printWidth {
				break
			} else {
				b.WriteString(", ")
			}
		}

		printLen = newPrintLen
	}

	return b.String()
}

// ListFull is List without the truncation to printWidth
func (s TtyStyler) ListFull(ins []string, style aurora.Color) string {
	if len(ins) == 0 {
		return s.au.Colorize("<none>", InfoStyle).String()
	}
	return strings.Join(utils.Map(ins, func(in string) string { return s.au.Colorize(in, style).String() }), ", ")
}

func (s TtyStyler) Map(ins map[string]any, style aurora.Color) string {
	if len(ins) == 0 {
		return s.au.Colorize("<none>", InfoStyle).String()
	}

	var b strings.Builder

	// TODO: printlen constraint

	for k, v := range ins {
		b.WriteString(k)
		b.WriteString("=")
		b.WriteString(s.au.Colorize(v, style).String())
		b.WriteString(" ")
	}

	return b.String()
}

func (s TtyStyler) PublicKeySummary(key crypto.PublicKey) string {
	return s.Noun(PublicKeyInfo(key))
}

// Key renders a key's kind (eg "public key"), algorithm, and fingerprints.
func (s TtyStyler) Key(kind string, key crypto.PublicKey) string {
	var b IndentingBuilder

	b.Printf("%s %s", kind, s.PublicKeySummary(key))
	b.NewLine()
	b.Indent()
	s.keyFingerprints(&b, key)
	b.Dedent()

	return b.String()
}

// EncryptedPrivateKey renders what's known about a passphrase-protected private key: its algorithm and fingerprints if the format reveals them, and how it's encrypted.
func (s TtyStyler) EncryptedPrivateKey(e *codec.EncryptedPrivateKeyError) string {
	var b IndentingBuilder

	algo := s.Info("<unknown algorithm>")
	switch {
	case e.PublicKey != nil:
		algo = s.PublicKeySummary(e.PublicKey)
	case e.Algorithm != "":
		algo = s.Noun(e.Algorithm)
	}
	b.Printf("private key %s (%s)", algo, s.Warn("passphrase protected"))
	b.NewLine()
	b.Indent()

	if e.PublicKey != nil {
		s.keyFingerprints(&b, e.PublicKey)
	}

	b.Tabs()
	if e.Encryption != "" {
		b.Printf("encryption: %s", e.Encryption)
	} else {
		b.Printf("encryption: %s", s.Info("<unknown>"))
	}
	b.NewLine()

	b.Dedent()

	return b.String()
}

// UnsupportedKey renders what's known about a key Go doesn't support (its algorithm, curve, or format). kind is eg "public key".
func (s TtyStyler) UnsupportedKey(kind string, e *codec.UnsupportedKeyError) string {
	var b IndentingBuilder

	b.Printf("%s %s (%s)", kind, s.Noun(e.Algorithm), s.Warn(e.Unsupported))
	b.NewLine()
	b.Indent()

	b.Tabs()
	if e.SPKIFingerprint != "" {
		b.Printf("spki sha256: %s", s.Bright(e.SPKIFingerprint))
	} else {
		b.Printf("spki sha256: %s", s.Info("<n/a>"))
	}
	b.NewLine()

	b.Dedent()

	return b.String()
}

func (s TtyStyler) keyFingerprints(b *IndentingBuilder, key crypto.PublicKey) {
	b.Tabs()
	if fp, err := codec.SPKIFingerprint(key); err == nil {
		b.Printf("spki sha256: %s", s.Bright(fp))
	} else {
		b.Printf("spki sha256: %s", s.Info("<n/a>"))
	}
	b.NewLine()

	b.Tabs()
	if fp, err := codec.SSHFingerprint(key); err == nil {
		b.Printf("ssh: %s", s.Bright(fp))
	} else {
		b.Printf("ssh: %s", s.Info("<n/a>"))
	}
	b.NewLine()
}

func (s TtyStyler) CertSummary(cert *x509.Certificate) string {
	caInfo := ""
	if cert.IsCA {
		caInfo += s.Ok("ca")
		caInfo += ", path len "
		if cert.MaxPathLen > 0 || cert.MaxPathLenZero {
			caInfo += s.Number(strconv.Itoa(cert.MaxPathLen))
		} else {
			caInfo += s.Info("unset")
		}
	} else {
		caInfo += s.Info("leaf")
	}

	return fmt.Sprintf(
		"[%s -> %s] %s %s sig %s [%s]",
		s.TimeOkExpired(cert.NotBefore, true),
		s.TimeOkExpired(cert.NotAfter, false),
		s.Addr(cert.Subject.String()),
		s.certPublicKeySummary(cert),
		s.SignatureAlgorithm(cert.SignatureAlgorithm, cert.Raw),
		// No need to print Issuer, cause that's the Subject of the next cert in the chain
		caInfo,
	)
}

// certPublicKeySummary is PublicKeySummary of cert's key, or if Go doesn't support it, its algorithm and that
func (s TtyStyler) certPublicKeySummary(cert *x509.Certificate) string {
	key, err := codec.CertificatePublicKey(cert)
	if unsupported, ok := errors.AsType[*codec.UnsupportedKeyError](err); ok {
		return fmt.Sprintf("%s (%s)", s.Noun(unsupported.Algorithm), s.Warn(unsupported.Unsupported))
	}
	if err != nil {
		return s.Fail("<invalid public key: " + err.Error() + ">")
	}
	return s.PublicKeySummary(key)
}

// SignatureAlgorithm names a certificate's or CRL's signature algorithm, given it parsed and raw, saying if Go doesn't support it
func (s TtyStyler) SignatureAlgorithm(algo x509.SignatureAlgorithm, raw []byte) string {
	name, supported := codec.SignatureAlgorithmName(algo, raw)
	if supported {
		return s.Noun(name)
	}
	return fmt.Sprintf("%s (%s)", s.Noun(name), s.Warn("algorithm "+codec.NotSupportedByGo))
}

func (s TtyStyler) Issuer(cert *x509.Certificate) string {
	if cert.Issuer.String() == cert.Subject.String() {
		return s.Info("<self-signed>")
	}
	return s.Addr(cert.Issuer.String())
}

func (s TtyStyler) certSansRenderer(cert *x509.Certificate) string {
	var b IndentingBuilder

	b.Printf("SANs:")
	anySans := false

	if len(cert.DNSNames) > 0 {
		b.Printf(" DNS %s", s.List(cert.DNSNames, AddrStyle))
		anySans = true
	}
	if len(cert.IPAddresses) > 0 {
		b.Printf(" IPs %s", s.List(utils.MapToString(cert.IPAddresses), AddrStyle))
		anySans = true
	}
	if len(cert.URIs) > 0 {
		b.Printf(" URIs %s", s.List(utils.Map(cert.URIs, s.Url), AddrStyle))
		anySans = true
	}
	if len(cert.EmailAddresses) > 0 {
		b.Printf(" Emails %s", s.List(cert.EmailAddresses, AddrStyle))
		anySans = true
	}

	if !anySans {
		b.Print(s.Info(" <none>"))
	}

	b.NewLine()

	return b.String()
}

// TODO: builder pattern (and verifiedCertChain)
func (s TtyStyler) certChain(chain, verificationPath []*x509.Certificate, systemRoots bool, headCb func(cert *x509.Certificate) string) string {
	var b IndentingBuilder

	head := chain[0]
	b.Linef("0: %s", s.CertSummary(head))
	if headCb != nil {
		b.Indent()
		b.Block(headCb(head))
		b.Dedent()
	}

	certs := verificationPath
	if certs == nil {
		certs = chain
	}

	for i := 1; i < len(certs); i++ {
		b.Tabs()
		b.Printf("%d: ", i)

		// Decided by membership rather than position: the presented chain can contain extra or misordered certs, which Verify() skips, so the verification path's indices don't line up with it.
		presented := verificationPath == nil || slices.ContainsFunc(chain, certs[i].Equal)
		// A verification path always ends in a trust anchor from the root pool, even if the peer presented it too
		anchor := verificationPath != nil && i == len(certs)-1
		poolLabel := "PROVIDED"
		if systemRoots {
			poolLabel = "INSTALLED"
		}
		switch {
		case presented && anchor:
			b.Printf("PRESENTED, %s ", poolLabel)
		case presented:
			b.Print("PRESENTED ")
		default:
			b.Printf("%s ", poolLabel)
		}

		// Presented chains are just whatever order the certs came in; flag any that aren't actually the issuer of the previous one.
		if !codec.IssuedBy(certs[i-1], certs[i]) {
			b.Printf("%s ", s.Fail("NOT ISSUER"))
		}

		b.Printf("%s", s.CertSummary(certs[i]))
		b.NewLine()
	}

	b.Linef("%d: %s", len(certs), s.Issuer(certs[len(certs)-1]))

	return b.String()
}

func (s TtyStyler) ServingCertChain(chain []*x509.Certificate) string {
	return s.certChain(chain, nil, false, s.certSansRenderer)
}
func (s TtyStyler) ClientCertChain(chain []*x509.Certificate) string {
	return s.certChain(chain, nil, false, s.certSansRenderer) // Client certs sometimes use SANs rather than CN for the name, eg that's where Istio looks
}

func (s TtyStyler) verifiedCertChain(
	chain []*x509.Certificate,
	caCerts []*x509.Certificate,
	validateAddr string,
	validateUsage []x509.ExtKeyUsage,
	headCb func(cert *x509.Certificate) string,
	verbose bool,
) string {
	var b IndentingBuilder

	if len(chain) == 0 {
		b.Line("Cert chain empty")
		return b.String()
	}

	head := chain[0]

	opts := x509.VerifyOptions{
		// We could pass a `DNSName: foo` here, but that calls 1stCert.VerifyHostname(foo), which we do manually below
		Intermediates: x509.NewCertPool(),
		KeyUsages:     validateUsage,
	}
	for _, cert := range chain[1:] {
		opts.Intermediates.AddCert(cert)
	}
	if len(caCerts) != 0 {
		opts.Roots = x509.NewCertPool()
		for _, caCert := range caCerts {
			opts.Roots.AddCert(caCert)
		}
	}
	// If no custom CA is given, leave opts.Roots nil, which uses system roots to verify. Ie can't give an _empty_ opts.Roots

	if verbose {
		if len(caCerts) == 0 {
			b.Line("Validating against system certs")
		}
		for _, caCert := range caCerts {
			b.Linef("Validating against: %s", s.CertSummary(caCert))
		}
		b.NewLine()
	}

	validChains, err := chain[0].Verify(opts)

	if err != nil {
		// Cert isn't valid: just print it and any chain it came with
		b.Block(s.certChain(chain, nil, false, headCb)) // TODO: print only the head cert in non-verbose mode (same in the other branch)
		b.NewLine()
	} else {
		// Cert is valid: print any and all paths to validation
		b.Line("Validation chain(s):")
		b.Indent()
		for _, validChain := range validChains {
			b.Block(s.certChain(chain, validChain, len(caCerts) == 0, headCb))
			b.NewLine()
		}
		b.Dedent()
	}

	b.Linef("Cert valid? %s", s.YesError(err))

	if validateAddr != "" {
		if ip := net.ParseIP(validateAddr); ip != nil {
			validateAddr = "[" + ip.String() + "]"
		}
		b.Linef("Requested SNI (%s) in DNS/IP SANs? %s; in CN? %s",
			s.au.Colorize(validateAddr, AddrStyle),
			s.YesError(head.VerifyHostname(validateAddr)), // Callers must strip any port; VerifyHostname handles the [] above
			s.YesInfo(strings.EqualFold(head.Subject.CommonName, validateAddr)),
		)
	}

	b.NewLine()

	return b.String()
}

func (s TtyStyler) VerifiedServingCertChain(chain []*x509.Certificate, caCerts []*x509.Certificate, validateAddr string, verbose bool) string {
	return s.verifiedCertChain(chain, caCerts, validateAddr, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, s.certSansRenderer, verbose)
}

// VerifiedClientCertChain renders chain, verified against caCert. With no caCert there's nothing to verify against (system roots aren't for client certs), so the chain is rendered unverified.
func (s TtyStyler) VerifiedClientCertChain(chain []*x509.Certificate, caCert *x509.Certificate, verbose bool) string {
	if caCert == nil && len(chain) != 0 {
		return s.Info("No client CA configured, so not verifying") + "\n" + s.ClientCertChain(chain)
	}
	return s.verifiedCertChain(chain, []*x509.Certificate{caCert}, "", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, s.certSansRenderer, verbose)
}

func (s TtyStyler) CertificateRequest(csr *x509.CertificateRequest) string {
	var b IndentingBuilder

	// TODO: add algos, keys, extensions, etc from the *x509.CertificateRequest type

	b.Printf("sub: %s", s.Addr(csr.Subject))
	b.NewLine()

	b.Println("SANs")
	b.Indent()

	b.Tabs()
	b.Printf("ip: %s", s.List(utils.MapToString(csr.IPAddresses), AddrStyle))
	b.NewLine()

	b.Tabs()
	b.Printf("dns: %s", s.List(csr.DNSNames, AddrStyle))
	b.NewLine()

	b.Tabs()
	b.Printf("uri: %s", s.List(utils.MapToString(csr.URIs), AddrStyle))
	b.NewLine()

	b.Dedent()

	return b.String()
}

func (s TtyStyler) jwtCommon(token *jwt.Token) *IndentingBuilder {
	var b IndentingBuilder

	b.Print(s.Noun("JWT"))
	claims := token.Claims.(*jwt.MapClaims)

	/* Times */

	b.Print(" [")

	start, err := claims.GetNotBefore()
	if err != nil || start == nil {
		start, err = claims.GetIssuedAt()
		if err != nil || start == nil {
			b.Print(s.Fail("?"))
		}
	}
	if err == nil && start != nil {
		b.Print(s.TimeOkExpired(start.Time, true))
	}

	b.Print(" -> ")

	if expires, err := claims.GetExpirationTime(); err == nil && expires != nil {
		b.Print(s.TimeOkExpired(expires.Time, false))
	} else {
		b.Print(s.Fail("?"))
	}

	b.Print("]")

	/* Other claims */

	id := (*claims)["id"]
	if idStr, ok := id.(string); ok {
		b.Printf(" id %s", s.Bright(idStr))
	}

	if sub, err := claims.GetSubject(); err == nil {
		b.Printf(" subj %s", s.Addr(sub))
	}

	if iss, err := claims.GetIssuer(); err == nil {
		b.Printf(" iss %s", s.Addr(iss))
	}

	if auds, err := claims.GetAudience(); err == nil && len(auds) != 0 {
		b.Printf(" aud %s", s.List(auds, AddrStyle))
	}

	return &b
}

func (s TtyStyler) JWTSummary(token *jwt.Token) string {
	return s.jwtCommon(token).String()
}
func (s TtyStyler) JWTFull(token *jwt.Token) string {
	b := s.jwtCommon(token)
	claims := *token.Claims.(*jwt.MapClaims)

	b.NewLine()
	b.Indent()
	b.Tabs()

	// The set that we've already printed. Not quite the Registered ones, because we also print ID, which isn't in that list
	specialClaims := map[string]bool{
		"exp": true,
		"iat": true,
		"nbf": true,
		"iss": true,
		"sub": true,
		"aud": true,
		"id":  true,
	}
	for k, v := range claims {
		if !specialClaims[k] {
			b.Printf("%s: %v; ", k, v)
		}
	}

	b.Dedent()

	return b.String()
}

// HandshakeSignature describes the scheme that signer, holding a key like pub, signs the TLS handshake with at version vers.
// crypto/tls doesn't expose it, so it's inferred, which is exact if the key can only make one scheme.
// If it can make several, and signer is Go and peerOffered (peer's signature_algorithms) is known, it's what Go chooses; otherwise all the candidates are listed.
// signer and peer name the two sides, eg "server" and "client".
func (s TtyStyler) HandshakeSignature(vers uint16, pub crypto.PublicKey, peerOffered []tls.SignatureScheme, signer, peer string) string {
	candidates := codec.HandshakeSignatureSchemes(vers, pub)
	if len(candidates) == 0 {
		return s.Warn(fmt.Sprintf("unknown (no %s handshake signature scheme for the %s's %s key)", tls.VersionName(vers), signer, PublicKeyInfo(pub)))
	}
	if len(candidates) == 1 {
		return s.Noun(candidates[0]) + s.Info(fmt.Sprintf(" (inferred from the %s's key)", signer))
	}

	several := "RSA keys support several"
	if _, ok := pub.(*ecdsa.PublicKey); ok {
		several = "ECDSA keys support several in TLS 1.2" // Bound to the curve in TLS 1.3
	} else if _, ok := pub.(*rsa.PublicKey); !ok {
		several = "this key supports several"
	}

	if peerOffered == nil {
		return "one of " + s.ListFull(utils.MapToString(candidates), NounStyle) + s.Info(fmt.Sprintf(" (inferred: %s; the %s picks)", several, signer))
	}
	scheme, ok := codec.InferHandshakeSignatureScheme(vers, pub, peerOffered)
	if !ok {
		return s.Fail(fmt.Sprintf("none (none of the %s's offered schemes suit the %s's key)", peer, signer))
	}
	return s.Noun(scheme) + s.Info(fmt.Sprintf(" (inferred: %s; Go picks the %s's first preference)", several, peer))
}
