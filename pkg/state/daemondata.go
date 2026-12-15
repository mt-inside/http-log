package state

import (
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"net"
	"time"
)

type DaemonData struct {
	TransportListenTime    time.Time
	TransportListenAddress net.Addr

	TlsOn              bool
	TlsServingSelfSign bool
	TlsServingCertPair *tls.Certificate
	TlsClientCA        *x509.Certificate

	AuthJwtValidateKey crypto.PublicKey

	EnrichTimeout time.Duration // For network fetches made to enrich the output, eg OIDC. 0 means no limit
}

func NewDaemonData() *DaemonData {
	return &DaemonData{}
}

func (dd *DaemonData) ServingProtocol() string {
	if dd.TlsOn {
		return "https"
	} else {
		return "http"
	}
}
