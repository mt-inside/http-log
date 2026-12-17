package state

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// This layer exists so that different op "stages" can use info from other ones, eg printing HSTS header info with TLS stuff
// TODO: However the reason it splits everything out like this is to provide compatibility with other server frameworks like lambda, CF workers, etc. This might prove to be a step too far to be useful, and maybe they all wanna have different outputters (in cmd/internal?) just sharing the stylers/biosen
type RequestData struct {
	TransportConnTime             time.Time
	TransportConnNo               uint64 // TODO. Where should this state be held?
	TransportRemoteAddress        net.Addr
	TransportLocalAddress         net.Addr // Note that this is not the same as the Server's TcpListenAddress, as that might be eg 0.0.0.0
	TransportProxyProtocol        bool
	TransportProxyProtocolVersion byte
	TransportCloseTime            time.Time // Only set for connections that close without a request

	TlsNegTime             time.Time
	TlsNegServerCert       *tls.Certificate
	TlsNegVersions         []uint16
	TlsNegSignatureSchemes []tls.SignatureScheme
	TlsNegGroups           []tls.CurveID // Key exchanges offered (supported_groups, formerly elliptic_curves; hence Go calling them curves)
	TlsNegCipherSuites     []uint16
	TlsNegALPN             []string

	TlsServerName  string
	TlsClientCerts []*x509.Certificate

	TlsAgreedTime        time.Time
	TlsAgreedVersion     uint16
	TlsAgreedCipherSuite uint16
	TlsAgreedCurveID     tls.CurveID // Key exchange mechanism; 0 if not (EC)DHE, eg TLS 1.2 RSA key exchange
	TlsAgreedALPN        string

	TlsHandshakeErrTime time.Time
	TlsHandshakeErr     error // Only set if the handshake failed

	HttpRequestNo       uint64 // Within the connection, from 1
	HttpRequestStarted  bool   // Some of a request was received. Only set for connections that close without a (complete, valid) request
	HttpRequestTime     time.Time
	HttpProtocolVersion string
	HttpMethod          string

	// All unescaped, ie have had the %XX used on the wire replaced with real characters
	HttpPath     string
	HttpQuery    string // For display only: unescaping is lossy (eg an escaped & becomes a real one), so it can't be re-parsed. Use HttpQueryValues
	HttpFragment string

	HttpQueryValues url.Values // Parsed from the escaped query on the wire

	HttpHeaders   http.Header
	HttpHost      string
	HttpUserAgent string

	HttpCookies map[string]*http.Cookie

	HttpHops []*Hop

	AuthJwt    *jwt.Token
	AuthJwtErr error

	AuthOIDC                     bool
	AuthOIDCDiscoSupportedClaims []string
	AuthOIDCDiscoSupportedSigs   []string
	AuthOIDCUserinfo             map[string]any
	AuthOIDCJwks                 map[string]any

	HttpBodyTime      time.Time // When the body finished being read
	HttpBodyErr       error
	HttpContentLength int64
	HttpContentType   string
	HttpBody          []byte
	HttpBodyLen       int64
}

func NewRequestData() *RequestData {
	return &RequestData{
		HttpCookies: map[string]*http.Cookie{},
	}
}

// ConnData is per-connection state that changes after the connection's set up, eg as requests arrive on it, so must be safe for concurrent use
type ConnData struct {
	Requests    atomic.Uint64 // HTTP requests started on this connection
	HttpStarted atomic.Bool   // Some bytes of an HTTP request have been received (net/http's StateActive)
}

// ForRequest makes the RequestData for one request on this connection.
// The receiver should be the connection's RequestData, which only has the transport and TLS fields set (they're only written before the first request, so they're safe to share).
// A connection can carry several requests: in sequence with keep-alive, or concurrently with h2.
func (d *RequestData) ForRequest() *RequestData {
	r := *d
	r.HttpCookies = map[string]*http.Cookie{}
	return &r
}
