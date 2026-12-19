package output

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"fmt"
	"net"
	"strings"

	"github.com/mt-inside/http-log/pkg/codec"
)

func ZipHostsPort(hosts []string, port string) (ret []string) {
	for _, host := range hosts {
		ret = append(ret, net.JoinHostPort(host, port))
	}
	return
}

// PublicKeyInfo summarises a key's algorithm and strength, as ALGORITHM[:PARAMETER].
// For RSA and ECDSA the parameter determines the private key's strength too: RSA's modulus is shared, and ECDSA's curve sets both key sizes.
func PublicKeyInfo(key crypto.PublicKey) string {
	switch pubKey := key.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA:%d", pubKey.Size()*8) // Modulus size, in bits
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ECDSA:%s", pubKey.Params().Name) // Curve, eg P-384
	case ed25519.PublicKey:
		return "Ed25519" // Only one size: 256-bit keys
	case *mldsa.PublicKey:
		return "ML-DSA:" + strings.TrimPrefix(pubKey.Parameters().String(), "ML-DSA-") // Parameter set, eg 65. Strength is determined by it; private keys are always a 32-byte seed
	case *codec.DSAPublicKey:
		return fmt.Sprintf("DSA:%d", pubKey.P.BitLen()) // Prime size, in bits
	case *ecdh.PublicKey:
		return fmt.Sprintf("ECDH:%s", pubKey.Curve()) // eg X25519
	default:
		return "<unknown public key type>"
	}
}
