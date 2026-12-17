package output

import (
	"crypto"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mt-inside/http-log/pkg/codec"
	"github.com/mt-inside/http-log/pkg/state"
	"github.com/mt-inside/http-log/pkg/utils"
)

/* TODO
* these should be PrintHead[Summary,Body] etc, and should take spelled-out arguments
* codec should contain methods to extract them from http.Request, lambda etc (see how JWT works)
*
* styler::List
*   - unit test this! Check the case where the list is short and we don't truncate, check moving the truncate/item boundaries over each other
*
* BIOS
* - is like commonRenderer - should have evertying that prints. (whole line, multi-line)
*   - only drivers should be calling bios. If func is called by a renderer, it goes on styler
* - Everything that returns a Value is on Styler (no iface case logStyler will return []string)
*   - if it adds color it MUST add a value so that log things don't call them by accident
* - Evertyhing that returns a string is in render_utils (logRenderers/Bios prolly call render_utils direct skipping a stlyer)
*   - Stylers format and add color, intra-line
* driver - the two mains, call codec, bios, renderer
* p-c tests is basically driver and renderer (cause it only does tty), so give it a stlyer and a bios
* - smell for renderers to get a BIOS cause they shouldn't be dealing with errors
* - styler: colorizelist etc
* - maybe a logStyler which can eg have YesNo; timefmt; take a string list, limit len, aggregate or whatever for passing to logr
 */

// TtyRenderer is an output implementation that pretty-prints to a tty device
type TtyRenderer struct {
	s      TtyStyler
	opOpts RendererOpts

	connStart time.Time // What rel timestamps are relative to; set by Output() on its copy of the renderer
}

// NewTtyRenderer returns a new outputter than pretty-prints to a tty device
func NewTtyRenderer(s TtyStyler, opOpts RendererOpts) TtyRenderer {
	return TtyRenderer{s: s, opOpts: opOpts}
}

// ts renders the timestamp that starts a line. Styler.Timestamp includes the space that separates it from the rest
func (o TtyRenderer) ts(t time.Time) string {
	switch o.opOpts.Timestamps {
	case "none":
		return ""
	case "rel":
		if o.connStart.IsZero() {
			return "" // eg the listening line: there's no connection to be relative to
		}
		return o.s.Timestamp(t, TimestampRelative, &o.connStart)
	default:
		return o.s.Timestamp(t, TimestampAbsolute, nil)
	}
}

func (o TtyRenderer) Output(srvData *state.DaemonData, reqData *state.RequestData, respData *state.ResponseData) {
	// o is a copy (value receiver), so this doesn't affect other connections. Each request's data is copied from its connection's, so this is the same for every request on a connection.
	o.connStart = reqData.TransportConnTime

	// Print each stage only if it was reached, and say why things stopped if they did

	if o.opOpts.ConnectionSummary {
		o.TransportSummary(reqData)
	} else if o.opOpts.ConnectionFull {
		o.TransportFull(reqData)
	}

	if srvData.TlsOn {
		if !reqData.TlsNegTime.IsZero() { // Got a ClientHello
			if o.opOpts.NegotiationFull {
				o.TLSNegFull(reqData, srvData)
			} else if o.opOpts.NegotiationSummary {
				o.TLSNegSummary(reqData)
			}
		}
		if !reqData.TlsAgreedTime.IsZero() { // Agreed parameters (the handshake can still fail after this, eg over client certs)
			if o.opOpts.TLSFull {
				o.TLSAgreedFull(reqData, srvData)
			} else if o.opOpts.TLSSummary {
				o.TLSAgreedSummary(reqData, srvData)
			}
		}
		// Printed whatever the output options, because it's where things stopped
		if reqData.TlsHandshakeErr != nil {
			fmt.Printf(
				"%sTLS handshake failed: %s\n",
				o.ts(reqData.TlsHandshakeErrTime),
				o.s.Fail(reqData.TlsHandshakeErr.Error()),
			)
		}
	}

	if reqData.HttpRequestTime.IsZero() {
		// The connection closed without an HTTP request. If TLS failed, we've already said why
		if reqData.TlsHandshakeErr == nil {
			msg := "Connection closed without receiving an HTTP request"
			if reqData.HttpRequestStarted {
				msg = "Connection closed after receiving part or all of an invalid HTTP request (net/http answers malformed ones with 400)"
			}
			fmt.Printf("%s%s\n", o.ts(reqData.TransportCloseTime), o.s.Warn(msg))
		}
		return
	}

	if o.opOpts.HeadFull {
		o.HeadFull(reqData)
	} else if o.opOpts.HeadSummary {
		// unless the request is in the weird proxy form or whatever, URL will only contain a path; scheme, host etc will be empty
		o.HeadSummary(reqData)
	}

	// Print only if the method would traditionally have a body
	if (o.opOpts.BodyFull || o.opOpts.BodySummary) && (reqData.HttpMethod == http.MethodPost || reqData.HttpMethod == http.MethodPut || reqData.HttpMethod == http.MethodPatch) {
		if o.opOpts.BodyFull {
			o.BodyFull(reqData)
		} else if o.opOpts.BodySummary {
			o.BodySummary(reqData)
		}
	}

	if o.opOpts.ResponseFull {
		o.ResponseFull(respData)
	} else if o.opOpts.ResponseSummary {
		o.ResponseSummary(respData)
	}
}

func (o TtyRenderer) ListenInfo(s *state.DaemonData) {
	fmt.Printf(
		"%sListening on %s %s\n",
		o.ts(s.TransportListenTime),
		o.s.Noun(s.TransportListenAddress.Network()),
		o.s.Addr(s.TransportListenAddress.String()),
	)

	if s.TlsOn {
		if s.TlsServingSelfSign {
			fmt.Printf(
				"\tTLS serving CA cert: %s\n",
				o.s.CertSummary(codec.HeadFromCertificate(s.TlsServingCertPair)),
			)
		} else {
			fmt.Printf("\tTLS serving cert:\n")
			fmt.Print(o.s.ServingCertChain(codec.ChainFromCertificate(s.TlsServingCertPair)))
		}
		if s.TlsClientCA != nil {
			fmt.Printf(
				"\tTLS client CA cert: %s\n",
				o.s.CertSummary(s.TlsClientCA),
			)
		}
	}
	if s.AuthJwtValidateKey != nil {
		fmt.Printf(
			"\tJWT validation public key: %s\n",
			o.s.PublicKeySummary(s.AuthJwtValidateKey),
		)
	}

	fmt.Println()
}

// requestNo renders which request this is on the connection, if any (connections are printed on their own if they close without one)
func (o TtyRenderer) requestNo(r *state.RequestData) string {
	if r.HttpRequestNo == 0 {
		return ""
	}
	return " request " + o.s.Bright(r.HttpRequestNo)
}

// TransportSummary summarises the TCP connection details
func (o TtyRenderer) TransportSummary(r *state.RequestData) {
	fmt.Printf(
		"%sConnection %s%s %s %s -> %s\n",
		o.ts(r.TransportConnTime),
		o.s.Bright(r.TransportConnNo),
		o.requestNo(r),
		o.s.Noun(r.TransportRemoteAddress.Network()),
		o.s.Addr(r.TransportRemoteAddress.String()),
		o.s.Addr(r.TransportLocalAddress.String()),
	)
}

// TransportFull prints full details on the TCP connection
func (o TtyRenderer) TransportFull(r *state.RequestData) {
	fmt.Printf(
		"%sConnection %s%s\n",
		o.ts(r.TransportConnTime),
		o.s.Bright(r.TransportConnNo),
		o.requestNo(r),
	)

	if r.TransportProxyProtocol {
		fmt.Printf("\tConnection used Proxy Protocol v%s\n", o.s.Noun(r.TransportProxyProtocolVersion))
	}

	for i, hop := range r.HttpHops {
		proto := "http"
		if hop.TLS {
			proto = "https"
		}
		if i == 0 {
			fmt.Printf(
				"%s (%s)\n",
				o.s.Addr(net.JoinHostPort(hop.ClientHost, hop.ClientPort)),
				o.s.Noun(hop.ClientAgent),
			)
		}
		fmt.Printf(
			"  --[%s/%s]->\n",
			o.s.Noun(proto),
			o.s.Noun(hop.Version),
		)
		fmt.Printf(
			"%s (%s)\n",
			o.s.Addr(net.JoinHostPort(hop.ServerHost, hop.ServerPort)),
			o.s.Noun(hop.ServerAgent),
		)
	}
}

// TLSNegSummary summarises the TLS negotiation
func (o TtyRenderer) TLSNegSummary(d *state.RequestData) {
	// TODO: class indentPrinter, ctor takes a timestamp which is used for indent 0, ?and others?
	fmt.Printf(
		"%sTLS negotiation: ServerName %s\n",
		o.ts(d.TlsNegTime),
		o.s.Addr(d.TlsServerName),
	)
}

// TLSNegFull prints full details on the TLS negotiation
func (o TtyRenderer) TLSNegFull(r *state.RequestData, s *state.DaemonData) {
	o.TLSNegSummary(r)

	if s.TlsServingSelfSign && r.TlsNegServerCert != nil { // Not made if the handshake fails before we're asked for it
		fmt.Printf("\tpresenting serving cert: %s\n", o.s.ServingCertChain(codec.ChainFromCertificate(r.TlsNegServerCert)))
	}

	fmt.Printf("\tsupported versions: %s\n", o.s.ListFull(utils.Map(r.TlsNegVersions, tls.VersionName), NounStyle))
	fmt.Printf("\tsupported signature schemes (handshake & cert): %s\n", o.s.ListFull(utils.MapToString(r.TlsNegSignatureSchemes), NounStyle))
	fmt.Printf("\tsupported key exchanges: %s\n", o.s.ListFull(utils.MapToString(r.TlsNegGroups), NounStyle))
	suites13, suites12 := []uint16{}, []uint16{}
	for _, id := range r.TlsNegCipherSuites {
		if codec.IsTLS13CipherSuite(id) {
			suites13 = append(suites13, id)
		} else {
			suites12 = append(suites12, id)
		}
	}
	fmt.Printf("\tsupported TLS 1.3 cypher suites (AEAD & HKDF hash): %s\n", o.s.ListFull(utils.Map(suites13, tls.CipherSuiteName), NounStyle))
	fmt.Printf("\tsupported TLS 1.2 cypher suites (key exchange, auth, cypher & MAC): %s\n", o.s.ListFull(utils.Map(suites12, tls.CipherSuiteName), NounStyle))
	fmt.Printf("\tsupported ALPN protos: %s\n", o.s.ListFull(r.TlsNegALPN, NounStyle))
}

func (o TtyRenderer) tlsAgreedCommon(d *state.RequestData) {
	fmt.Printf("%s%s sni %s => alpn %s",
		o.ts(d.TlsAgreedTime),
		o.s.Noun(tls.VersionName(d.TlsAgreedVersion)),
		o.s.Addr(d.TlsServerName),
		o.s.Noun(d.TlsAgreedALPN),
	)
}

// TLSSummary summarises the connection transport
func (o TtyRenderer) TLSAgreedSummary(r *state.RequestData, s *state.DaemonData) {
	o.tlsAgreedCommon(r)
	fmt.Println()

	if len(r.TlsClientCerts) > 0 {
		//TODO: CertSummaryVerified() (pass in ca, verify, just print valid? YesError() on the the end of the line)
		fmt.Printf("\tclient cert %s\n",
			o.s.CertSummary(r.TlsClientCerts[0]),
		)
	}
	// TODO: print that we didn't get any client certs (always print), and whether we asked for them or not (print the message as an info or warn)
}

// TLSAgreedFull prints full details on the connection transport
func (o TtyRenderer) TLSAgreedFull(r *state.RequestData, s *state.DaemonData) {
	o.tlsAgreedCommon(r)
	fmt.Println()

	servingPair := s.TlsServingCertPair
	if s.TlsServingSelfSign {
		servingPair = r.TlsNegServerCert // Generated per-SNI
	}
	var servingKey crypto.PublicKey
	if servingPair != nil {
		servingKey = codec.HeadFromCertificate(servingPair).PublicKey
	}

	if r.TlsAgreedVersion >= tls.VersionTLS13 {
		o.tlsAgreedFull13(r, servingKey)
	} else {
		o.tlsAgreedFull12(r, servingKey)
	}

	if len(r.TlsClientCerts) > 0 {
		fmt.Printf("\tclient cert received\n")
		// We don't know what Go's server offered in the CertificateRequest (it's unexported), or how the client chooses, so this lists all the candidates
		fmt.Printf("\tclient handshake signature (CertificateVerify) %s\n", o.s.HandshakeSignature(r.TlsAgreedVersion, r.TlsClientCerts[0].PublicKey, nil, "client", "server"))
		fmt.Print(o.s.VerifiedClientCertChain(r.TlsClientCerts, s.TlsClientCA, true))
	}
}

func (o TtyRenderer) tlsAgreedFull13(r *state.RequestData, servingKey crypto.PublicKey) {
	fmt.Printf("\tkey exchange (group) %s\n", o.s.Noun(r.TlsAgreedCurveID))
	fmt.Printf("\tcypher suite (AEAD & HKDF hash) %s\n", o.s.Noun(tls.CipherSuiteName(r.TlsAgreedCipherSuite)))
	fmt.Printf("\tserver handshake signature (CertificateVerify) %s\n", o.s.HandshakeSignature(r.TlsAgreedVersion, servingKey, r.TlsNegSignatureSchemes, "server", "client"))
}

// tlsAgreedFull12 is for TLS 1.2 and earlier
func (o TtyRenderer) tlsAgreedFull12(r *state.RequestData, servingKey crypto.PublicKey) {
	rsaKex := r.TlsAgreedCurveID == 0 // crypto/tls: 0 means RSA key exchange; it doesn't do finite-field DHE
	if rsaKex {
		fmt.Printf("\tkey exchange %s %s\n", o.s.Noun("RSA"), o.s.Warn("(the client encrypts the premaster secret to the serving cert's key; no forward secrecy)"))
	} else {
		fmt.Printf("\tkey exchange %s, curve %s\n", o.s.Noun("ECDHE"), o.s.Noun(r.TlsAgreedCurveID))
	}
	fmt.Printf("\tcypher suite (key exchange, auth, cypher & MAC) %s\n", o.s.Noun(tls.CipherSuiteName(r.TlsAgreedCipherSuite)))
	if rsaKex {
		fmt.Printf("\tserver handshake signature %s %s\n", o.s.Noun("none"), o.s.Info("(with RSA key exchange, the server proves it holds the key by decrypting)"))
	} else {
		fmt.Printf("\tserver handshake signature (ServerKeyExchange) %s\n", o.s.HandshakeSignature(r.TlsAgreedVersion, servingKey, r.TlsNegSignatureSchemes, "server", "client"))
	}
}

// HeadSummary summarises the application-layer request header
func (o TtyRenderer) HeadSummary(d *state.RequestData) {
	fmt.Printf(
		"%sHTTP/%s %s %s %s by %s (%s headers, %s cookie values)\n",
		o.ts(d.HttpRequestTime),
		o.s.Noun(d.HttpProtocolVersion),
		o.s.Verb(d.HttpMethod),
		o.s.Addr(d.HttpHost),
		// url.Host should be empty for a normal request. TODO assert that it is, investigate the types of req we get if someone thinks we're a proxy and print that info
		o.s.PathElements(d.HttpPath, d.HttpQuery, d.HttpFragment),
		o.s.Noun(d.HttpUserAgent),
		o.s.Noun(len(d.HttpHeaders)),
		o.s.Noun(len(d.HttpCookies)),
	)

	if d.AuthJwt != nil {
		fmt.Printf("%s%s [valid? %s]\n",
			o.ts(d.HttpRequestTime),
			o.s.JWTSummary(d.AuthJwt),
			o.s.YesError(d.AuthJwtErr),
		)
	}
}

// HeadFull prints full contents of the application-layer request header
func (o TtyRenderer) HeadFull(d *state.RequestData) {
	// TODO: share this fn with header printing in print-cert::responseData.Print

	fmt.Printf(
		"%sHTTP/%s %s %s %s\n",
		o.ts(d.HttpRequestTime),
		o.s.Noun(d.HttpProtocolVersion),
		o.s.Verb(d.HttpMethod),
		o.s.Addr(d.HttpHost),
		o.s.Addr(d.HttpPath),
	)

	if len(d.HttpQueryValues) > 0 {
		fmt.Println("Query")
		for _, k := range slices.Sorted(maps.Keys(d.HttpQueryValues)) {
			fmt.Printf("\t%s = %v\n", o.s.Addr(k), o.s.Noun(strings.Join(d.HttpQueryValues[k], ",")))
		}
	}
	if len(d.HttpFragment) > 0 {
		fmt.Printf("Fragment: %s\n", o.s.Addr(d.HttpFragment))
	}

	if len(d.HttpHeaders) > 0 {
		fmt.Println("Headers")
	} else {
		fmt.Println("No Headers")
	}
	// TODO: make a renderOptinoalArray that does the Info(<none>) if it's empty, and takes a style and prints that for list items (only) using the normal renderColoredList()
	for k, vs := range d.HttpHeaders {
		for _, v := range vs {
			// We deliberately "unfold" headers with multiple values, however they're sent on the wire (which the library doesn't let us see), as it's easier to read.
			fmt.Printf("\t%s = %v\n", o.s.Addr(k), o.s.Noun(o.s.Truncate(v)))
		}
	}
	if len(d.HttpHeaders) == 0 {
		fmt.Println(o.s.Info("\t<none>"))
	}

	if len(d.HttpCookies) > 0 {
		fmt.Println("Cookies")
	}
	for n, c := range d.HttpCookies {
		val := c.Value
		decoded := ""
		// Don't actually print the decoded base64, cause it's likely to contain non-printing chars
		if _, err := base64.StdEncoding.DecodeString(val); err == nil {
			decoded = " (valid base64)"
		}
		fmt.Printf("\t%s%s = %s\n", o.s.Addr(n), decoded, o.s.Noun(o.s.Truncate(val)))
	}

	if d.AuthJwt != nil {
		fmt.Printf("%s%s\n", o.ts(d.HttpRequestTime), o.s.JWTSummary(d.AuthJwt))

		// TODO: move these bits into an styler::JWTFull (which calls JWTSummary).
		// - here, and the above JWTSummary call site should call JWTFull
		// - leave JTWSummary public, cause print-cert uses it
		// - print-cert should call JWTFull iff it's in head-full mode
		sigAlgo, hashAlgo := codec.JWTSignatureInfo(d.AuthJwt)
		fmt.Printf("\tSignature %s (hash %s)\n", o.s.Noun(sigAlgo), o.s.Noun(hashAlgo))

		fmt.Printf("\tvalid? %s\n", o.s.YesError(d.AuthJwtErr))
	}

	if d.AuthOIDC {
		fmt.Printf("%sOIDC\n", o.ts(d.HttpRequestTime))
		fmt.Printf("\tDiscovery: IdToken sig algos %s; Supported claims %s\n", o.s.List(d.AuthOIDCDiscoSupportedSigs, NounStyle), o.s.Number(len(d.AuthOIDCDiscoSupportedClaims)))
		fmt.Printf("\tExtra Userinfo (%s/%s): %s\n", o.s.Number(len(d.AuthOIDCUserinfo)), o.s.Number(len(d.AuthOIDCDiscoSupportedClaims)), o.s.Map(d.AuthOIDCUserinfo, NounStyle))
	}

}

func (o TtyRenderer) bodyCommon(r *state.RequestData) bool {
	fmt.Printf("Body read ok: %s\n", o.s.YesError(r.HttpBodyErr))

	fmt.Printf(
		"%sHTTP request body: alleged %s bytes of %s, actual length read %s\n",
		o.ts(r.HttpBodyTime),
		o.s.Bright(r.HttpContentLength),
		o.s.Noun(r.HttpContentType),
		o.s.Bright(r.HttpBodyLen),
	)

	return r.HttpBodyErr == nil
}

// BodySummary summarises the application-layer request body
func (o TtyRenderer) BodySummary(r *state.RequestData) {
	if o.bodyCommon(r) {
		body := r.HttpBody
		var shown int
		if utf8.Valid(body) {
			shown = min(len(body), 72)
			for shown < len(body) && !utf8.RuneStart(body[shown]) {
				shown-- // Don't split a multi-byte character
			}
			fmt.Print(string(body[:shown]))
		} else {
			// Hex is 3 characters per byte, so this is about as wide as the text case
			shown = min(len(body), 24)
			fmt.Printf("%s % x", o.s.Info("[not UTF-8; hex]"), body[:shown])
		}
		if len(body) > shown {
			fmt.Printf("<%d bytes elided>", len(body)-shown)
		}

		if len(body) > 0 {
			fmt.Println()
		}
	}
}

// BodyFull prints full contents of the application-layer request body
func (o TtyRenderer) BodyFull(r *state.RequestData) {
	if o.bodyCommon(r) {
		if utf8.Valid(r.HttpBody) {
			fmt.Print(string(r.HttpBody))
			if len(r.HttpBody) > 0 {
				fmt.Println()
			}
		} else {
			fmt.Println(o.s.Info("[not UTF-8; hex dump]"))
			fmt.Print(hex.Dump(r.HttpBody)) // Ends in a newline
		}
	}
}

// passthrough prints what happened when passing the request upstream, if we did
func (o TtyRenderer) passthrough(r *state.ResponseData, full bool) {
	if r.PassthroughURL != nil {
		fmt.Printf("%sProxy to %s", o.ts(r.ProxyRequestTime), o.s.Noun(r.PassthroughURL.String()))
		if r.PassthroughErr == nil {
			fmt.Print(" (response is forwarded)")
		}
		fmt.Println()
		if full && r.PassthroughLocalAddress != nil {
			fmt.Printf(
				"\t connection %s -> %s\n",
				o.s.Addr(r.PassthroughLocalAddress.String()),
				o.s.Addr(r.PassthroughRemoteAddress.String()),
			)
		}
	}
	if r.PassthroughErr != nil {
		fmt.Printf("\t%s\n", o.s.Fail(r.PassthroughErr.Error()))
	}
}

func (o TtyRenderer) ResponseSummary(r *state.ResponseData) {
	o.passthrough(r, false)
	fmt.Printf(
		"%sResponding with %s\n",
		o.ts(r.HttpHeaderTime),
		o.s.Noun(fmt.Sprintf("%d %s", r.HttpStatusCode, http.StatusText(r.HttpStatusCode))),
	)
	// - Don't give any more info about connection to upstream and its response; use print-cert if you wanna do that
}
func (o TtyRenderer) ResponseFull(r *state.ResponseData) {
	o.passthrough(r, true)
	fmt.Printf(
		"%sResponding with %s\n",
		o.ts(r.HttpHeaderTime),
		o.s.Noun(fmt.Sprintf("%d %s", r.HttpStatusCode, http.StatusText(r.HttpStatusCode))),
	)
	if !r.HttpBodyTime.IsZero() { // Not recorded for error responses
		fmt.Printf(
			"%sHTTP response body: attempting %s bytes of %s, actual length written %s\n",
			o.ts(r.HttpBodyTime),
			o.s.Bright(r.HttpContentLength),
			o.s.Noun(r.HttpContentType),
			o.s.Bright(r.HttpBodyLen),
		)
	}
	// - Don't give any more info about connection to upstream and its response; use print-cert if you wanna do that
}
