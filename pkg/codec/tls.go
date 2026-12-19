// The independent cryptographic settings of a TLS 1.3 connection, which are easy to conflate.
//
// | # | Setting                                       | What it does                                                                | Chosen by                                                   | Examples                                                 | Go / here                                                                    |
// |---|-----------------------------------------------|-----------------------------------------------------------------------------|-------------------------------------------------------------|----------------------------------------------------------|------------------------------------------------------------------------------|
// | 1 | Key exchange ("group"; historically "curve")  | Agrees a shared secret without sending it. Fresh per connection             | Client offers (supported_groups), server picks              | X25519, P-256, X25519MLKEM768                            | tls.CurveID; TlsNegGroups, TlsAgreedCurveID                                  |
// | 2 | Cert key type                                 | Long-lived key pair whose public half is in the leaf cert. Proves identity  | Whoever made the cert                                       | RSA:2048, ECDSA:P-384, Ed25519, ML-DSA:65                | cert.PublicKeyAlgorithm; output.PublicKeyInfo                                |
// | 3 | Handshake signature scheme                    | Signs the handshake with that key (CertificateVerify), proving possession   | Client offers (signature_algorithms), server picks one its  | ecdsa_secp384r1_sha384, rsa_pss_rsae_sha256, ed25519,    | tls.SignatureScheme; TlsNegSignatureSchemes. The agreed one isn't exposed by |
// |   |                                               | Key type + hash + padding                                                   | key can make                                                | mldsa65                                                  | crypto/tls, so it's inferred: HandshakeSignatureSchemes                      |
// | 4 | Cert signature algorithm                      | The issuer's signature on each cert in the chain. Depends on the ISSUER's   | The CA, at issuance                                         | ECDSA-SHA384, SHA256-RSA, ML-DSA-65                      | cert.SignatureAlgorithm; "sig ..." in chain output                           |
// |   |                                               | key, not the cert's own                                                     |                                                             |                                                          |                                                                              |
// | 5 | Cipher suite                                  | Symmetric encryption of application data (AEAD), plus the hash HKDF uses to | Client offers, server picks                                 | TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256     | ConnectionState.CipherSuite; TlsAgreedCipherSuite, IsTLS13CipherSuite        |
// |   |                                               | derive keys from the shared secret                                          |                                                             |                                                          |                                                                              |
// | 6 | Protocol version                              | Decides what all the others mean                                            | Negotiated                                                  | TLS 1.2, TLS 1.3                                         | ConnectionState.Version; TlsAgreedVersion                                    |
//
//	ClientHello: versions, cipher suites, groups (+ key shares), signature schemes, SNI, ALPN
//	ServerHello: picks version, cipher suite, group  --> (1) key exchange --> shared secret --HKDF, (5)'s hash--> symmetric keys
//	Certificate: leaf + intermediates                --> (2) key type, (4) signed by issuers
//	CertificateVerify: signs the handshake           --> (3) signature scheme
//	Application data: encrypted with (5)'s AEAD
//
// Notes:
//   - mTLS: 2-4 apply again to the client's cert, independently (it can be a different key type).
//   - "Curve" means two unrelated things: a P-384 cert key (2) and P-384 key exchange (1). In TLS 1.3 the cert key only signs, never encrypts;
//     eg an ECDSA:P-384 cert commonly gets X25519MLKEM768 key exchange and TLS_AES_128_GCM_SHA256.
//   - A chain can mix algorithms (see pki/out/tls/mixed): RSA root -> ECDSA intermediate -> ML-DSA leaf. 4 changes at each link; 3 follows the leaf's key.
//   - TLS 1.2 differs:
//      - Cipher suites bundle everything: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 = ECDHE key exchange, RSA cert, AES-128-GCM, SHA-256 (MAC/PRF).
//        TLS 1.3 suites name only the symmetric part.
//      - The server's handshake signature is over ServerKeyExchange, not CertificateVerify.
//      - ECDSA signature schemes aren't bound to the key's curve (a P-384 key can sign ecdsa_secp256r1_sha256); ML-DSA isn't defined.
//      - TLS_RSA_WITH_* suites have no separate key exchange (CurveID 0): the client encrypts the premaster secret to the cert's RSA key,
//        so there's no handshake signature and no forward secrecy. Go no longer negotiates them by default.
//   - Post-quantum: key exchange (1) protects secrecy, and recorded traffic can be decrypted later, hence hybrid ML-KEM being the default already.
//     Signatures (2-4) protect identity, which only has to resist quantum attack at connection time, so ML-DSA certs are less urgent.
//   - Also negotiated, but not cryptographic choices: SNI (hostname), ALPN (application protocol), session resumption / PSK.

package codec

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

// ParsePublicKey parses the first PEM block of bytes as a public key; see ParsePublicKeyBlock.
func ParsePublicKey(bytes []byte) (crypto.PublicKey, error) {
	block, _ := pem.Decode(bytes)
	if block == nil {
		return nil, errors.New("file does not contain PEM-encoded data")
	}
	return ParsePublicKeyBlock(block)
}

// ParsePublicKeyBlock parses block as a public key, by its type: PKCS#1 ("RSA PUBLIC KEY"), a certificate's key ("CERTIFICATE"), or PKIX ("PUBLIC KEY", and any other type).
func ParsePublicKeyBlock(block *pem.Block) (crypto.PublicKey, error) {
	switch block.Type {
	case "RSA PUBLIC KEY":
		key, err := x509.ParsePKCS1PublicKey(block.Bytes)
		if err != nil {
			return nil, err // Not a typed nil
		}
		return key, nil
	case "CERTIFICATE":
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		return cert.PublicKey, nil
	default:
		return ParsePKIXPublicKey(block.Bytes)
	}
}

// ParsePKIXPublicKey is x509.ParsePKIXPublicKey, plus DSA keys (as *DSAPublicKey), and UnsupportedKeyAlgorithmError for well-formed keys whose algorithm Go doesn't support.
func ParsePKIXPublicKey(der []byte) (crypto.PublicKey, error) {
	var info spki
	wellFormed := unmarshalAll(der, &info) == nil
	if wellFormed && info.Algorithm.Algorithm.Equal(oidDSA) {
		return parseDSAPublicKey(info.Algorithm, info.PublicKey)
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil && wellFormed {
		if name, unsupported := keyAlgorithm(info.Algorithm, info.PublicKey.RightAlign(), nil); unsupported != "" {
			return nil, &UnsupportedKeyAlgorithmError{Algorithm: name, Unsupported: unsupported, SPKIFingerprint: sha256Base64(der)}
		}
	}
	return key, err
}

// CertificatePublicKey is cert's public key. For DSA keys, it's a *DSAPublicKey (crypto/x509 makes a deprecated *dsa.PublicKey).
// For keys whose algorithm Go doesn't support, which crypto/x509 leaves nil, it's an UnsupportedKeyAlgorithmError.
func CertificatePublicKey(cert *x509.Certificate) (crypto.PublicKey, error) {
	if cert.PublicKey != nil && cert.PublicKeyAlgorithm != x509.DSA {
		return cert.PublicKey, nil
	}
	return ParsePKIXPublicKey(cert.RawSubjectPublicKeyInfo)
}

// NotSupportedByGo ends messages about things that are valid, but that Go's crypto libraries can't parse or use, so as not to imply they're malformed.
const NotSupportedByGo = "not supported by Go's crypto libraries"

// UnsupportedKeyAlgorithmError is returned by ParsePublicKeyBlock and ParsePrivateKeyBlock for well-formed PKIX and PKCS#8 keys that Go doesn't support:
// their algorithm, their elliptic curve, or (for ML-DSA private keys without the seed) their format. It has what can be learned without parsing the key itself.
type UnsupportedKeyAlgorithmError struct {
	// Algorithm is named like output.PublicKeyInfo, eg "Ed448", "ECDSA:secp256k1", "ML-KEM:768", else it's the OID
	Algorithm string
	// Unsupported says what Go doesn't support, eg "algorithm not supported by Go's crypto libraries"
	Unsupported string
	// SPKIFingerprint is as SPKIFingerprint's, if the public key is known: always for public keys; for private keys, if the PKCS#8 includes it. Else empty
	SPKIFingerprint string
}

func (e *UnsupportedKeyAlgorithmError) Error() string {
	return e.Algorithm + " key: " + e.Unsupported
}

// Key algorithms, named like output.PublicKeyInfo. Those Go supports are in supportedKeyAlgorithms.
var keyAlgorithms = map[string]string{
	"1.2.840.113549.1.1.1":    "RSA",
	"1.2.840.113549.1.1.10":   "RSA-PSS",
	"1.2.840.10040.4.1":       "DSA",
	"1.2.840.10045.2.1":       "ECDSA",
	"1.2.840.113549.1.3.1":    "DH",
	"1.2.840.10046.2.1":       "DH:X9.42",
	"1.3.101.110":             "ECDH:X25519",
	"1.3.101.111":             "ECDH:X448",
	"1.3.101.112":             "Ed25519",
	"1.3.101.113":             "Ed448",
	"2.16.840.1.101.3.4.3.17": "ML-DSA:44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA:65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA:87",
	"2.16.840.1.101.3.4.4.1":  "ML-KEM:512",
	"2.16.840.1.101.3.4.4.2":  "ML-KEM:768",
	"2.16.840.1.101.3.4.4.3":  "ML-KEM:1024",
	"2.16.840.1.101.3.4.3.20": "SLH-DSA:SHA2-128s",
	"2.16.840.1.101.3.4.3.21": "SLH-DSA:SHA2-128f",
	"2.16.840.1.101.3.4.3.22": "SLH-DSA:SHA2-192s",
	"2.16.840.1.101.3.4.3.23": "SLH-DSA:SHA2-192f",
	"2.16.840.1.101.3.4.3.24": "SLH-DSA:SHA2-256s",
	"2.16.840.1.101.3.4.3.25": "SLH-DSA:SHA2-256f",
	"2.16.840.1.101.3.4.3.26": "SLH-DSA:SHAKE-128s",
	"2.16.840.1.101.3.4.3.27": "SLH-DSA:SHAKE-128f",
	"2.16.840.1.101.3.4.3.28": "SLH-DSA:SHAKE-192s",
	"2.16.840.1.101.3.4.3.29": "SLH-DSA:SHAKE-192f",
	"2.16.840.1.101.3.4.3.30": "SLH-DSA:SHAKE-256s",
	"2.16.840.1.101.3.4.3.31": "SLH-DSA:SHAKE-256f",
	"1.2.643.7.1.1.1.1":       "GOST-2012:256",
	"1.2.643.7.1.1.1.2":       "GOST-2012:512",
}

var supportedKeyAlgorithms = []string{"RSA", "DSA", "ECDH:X25519", "Ed25519", "ML-DSA:44", "ML-DSA:65", "ML-DSA:87"} // ECDSA depends on the curve

// Named elliptic curves. Those Go supports are in supportedCurves.
var curves = map[string]string{
	"1.3.132.0.33":          "P-224",
	"1.2.840.10045.3.1.7":   "P-256",
	"1.3.132.0.34":          "P-384",
	"1.3.132.0.35":          "P-521",
	"1.3.132.0.10":          "secp256k1",
	"1.3.36.3.3.2.8.1.1.7":  "brainpoolP256r1",
	"1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
	"1.3.36.3.3.2.8.1.1.13": "brainpoolP512r1",
	"1.2.156.10197.1.301":   "SM2",
}

var supportedCurves = []string{"P-224", "P-256", "P-384", "P-521"}

// curveName names an EC parameters field (RFC 5480 2.1.1): a named curve's name or OID, or "<explicit curve>"
func curveName(params []byte) string {
	var oid asn1.ObjectIdentifier
	if unmarshalAll(params, &oid) != nil {
		return "<explicit curve>" // specifiedCurve; or implicitCurve, which PKIX forbids
	}
	return oidName(oid, curves)
}

// keyAlgorithm names a key's algorithm, and if Go doesn't support it, says what's unsupported (the algorithm or the curve), else returns "".
// pubKey and privKey are the encoded keys, if known, for algorithms whose size is in the key itself (RSA-PSS).
func keyAlgorithm(algo pkix.AlgorithmIdentifier, pubKey, privKey []byte) (name, unsupported string) {
	name = oidName(algo.Algorithm, keyAlgorithms)
	switch name {
	case "ECDSA":
		curve := curveName(algo.Parameters.FullBytes)
		if !slices.Contains(supportedCurves, curve) {
			unsupported = "curve " + NotSupportedByGo
		}
		return name + ":" + curve, unsupported
	case "RSA-PSS":
		if k, err := x509.ParsePKCS1PublicKey(pubKey); err == nil {
			name = fmt.Sprintf("%s:%d", name, k.Size()*8)
		} else if k, err := x509.ParsePKCS1PrivateKey(privKey); err == nil {
			name = fmt.Sprintf("%s:%d", name, k.Size()*8)
		}
	}
	if !slices.Contains(supportedKeyAlgorithms, name) {
		unsupported = "algorithm " + NotSupportedByGo
	}
	return name, unsupported
}

func sha256Base64(der []byte) string {
	sum := sha256.Sum256(der)
	return base64.StdEncoding.EncodeToString(sum[:])
}

// spki is SubjectPublicKeyInfo (RFC 5280 4.1)
type spki struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// PrivateKey is the method every stdlib private key type has (see crypto.PrivateKey).
// It's narrower than crypto.Signer so as to include X25519 keys (*ecdh.PrivateKey), which can't sign.
type PrivateKey interface {
	Public() crypto.PublicKey
}

// EncryptedPrivateKeyError is returned by ParsePrivateKey for passphrase-protected keys, with whatever can be learned without the passphrase.
type EncryptedPrivateKeyError struct {
	// PublicKey is set if the format stores it in the clear (OpenSSH does; PKCS#8 and legacy PEM encryption don't), else nil
	PublicKey crypto.PublicKey
	// Algorithm is the key's algorithm family, eg "RSA", if known when PublicKey isn't (legacy PEM encryption leaves the block type in the clear), else empty
	Algorithm string
	// Encryption describes the encryption scheme, eg "PKCS#8 PBES2: AES-256-CBC, key from PBKDF2-HMAC-SHA256 (2048 iterations)"
	Encryption string
}

func (e *EncryptedPrivateKeyError) Error() string {
	return "private key is encrypted"
}

// ParsePrivateKey parses the first PEM block of bytes as a private key; see ParsePrivateKeyBlock.
func ParsePrivateKey(bytes []byte) (PrivateKey, error) {
	block, _ := pem.Decode(bytes)
	if block == nil {
		return nil, errors.New("file does not contain PEM-encoded data")
	}
	return ParsePrivateKeyBlock(block)
}

// DSAPublicKey is a DSA public key (FIPS 186-4). DSA keys are parsed here, as crypto/dsa is deprecated (and x/crypto/ssh's DSA support with it).
type DSAPublicKey struct {
	P, Q, G *big.Int // Domain parameters
	Y       *big.Int
}

// DSAPrivateKey is a DSA private key.
type DSAPrivateKey struct {
	DSAPublicKey
	X *big.Int
}

func (k *DSAPrivateKey) Public() crypto.PublicKey { return &k.DSAPublicKey }

// dsaParameters is Dss-Parms (RFC 3279 2.3.2)
type dsaParameters struct{ P, Q, G *big.Int }

var oidDSA = asn1.ObjectIdentifier{1, 2, 840, 10040, 4, 1}

// dsaSPKI is key's DER-encoded SubjectPublicKeyInfo (RFC 3279 2.3.2)
func dsaSPKI(key *DSAPublicKey) ([]byte, error) {
	params, err := asn1.Marshal(dsaParameters{key.P, key.Q, key.G})
	if err != nil {
		return nil, err
	}
	y, err := asn1.Marshal(key.Y)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(spki{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: oidDSA, Parameters: asn1.RawValue{FullBytes: params}},
		PublicKey: asn1.BitString{Bytes: y, BitLength: 8 * len(y)},
	})
}

// parseDSAPublicKey parses a DSA SubjectPublicKeyInfo's parameters and key
func parseDSAPublicKey(algo pkix.AlgorithmIdentifier, key asn1.BitString) (*DSAPublicKey, error) {
	var params dsaParameters
	if err := unmarshalAll(algo.Parameters.FullBytes, &params); err != nil {
		return nil, fmt.Errorf("invalid DSA parameters: %w", err)
	}
	var y *big.Int
	if err := unmarshalAll(key.RightAlign(), &y); err != nil {
		return nil, fmt.Errorf("invalid DSA public key: %w", err)
	}
	return &DSAPublicKey{params.P, params.Q, params.G, y}, nil
}

// parseDSAPKCS8 parses a DSA PKCS#8 private key, deriving the public key
func parseDSAPKCS8(info pkcs8) (*DSAPrivateKey, error) {
	var params dsaParameters
	if err := unmarshalAll(info.Algorithm.Parameters.FullBytes, &params); err != nil {
		return nil, fmt.Errorf("invalid DSA parameters: %w", err)
	}
	var x *big.Int
	if err := unmarshalAll(info.PrivateKey, &x); err != nil {
		return nil, fmt.Errorf("invalid DSA private key: %w", err)
	}
	if params.P.Sign() <= 0 {
		return nil, errors.New("invalid DSA parameters: p isn't positive")
	}
	y := new(big.Int).Exp(params.G, x, params.P)
	return &DSAPrivateKey{DSAPublicKey{params.P, params.Q, params.G, y}, x}, nil
}

// parseOpenSSLDSA parses OpenSSL's DSA private key format ("DSA PRIVATE KEY")
func parseOpenSSLDSA(der []byte) (*DSAPrivateKey, error) {
	var k struct {
		Version       int
		P, Q, G, Y, X *big.Int
	}
	if err := unmarshalAll(der, &k); err != nil {
		return nil, err
	}
	if k.Version != 0 {
		return nil, fmt.Errorf("unsupported DSA private key version %d", k.Version)
	}
	return &DSAPrivateKey{DSAPublicKey{k.P, k.Q, k.G, k.Y}, k.X}, nil
}

// ParsePrivateKeyBlock parses block as a private key, in any of the formats:
// PKCS#8 ("PRIVATE KEY"), PKCS#1 ("RSA PRIVATE KEY"), SEC1 ("EC PRIVATE KEY"), OpenSSL's DSA ("DSA PRIVATE KEY"), or OpenSSH ("OPENSSH PRIVATE KEY").
// Ed25519 keys are returned as ed25519.PrivateKey, whatever the format, and DSA keys as *DSAPrivateKey.
func ParsePrivateKeyBlock(block *pem.Block) (PrivateKey, error) {
	// Legacy OpenSSL encryption, of PKCS#1 or SEC1
	if strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED") {
		cipher, _, _ := strings.Cut(block.Headers["DEK-Info"], ",")
		if cipher == "" {
			cipher = "<unknown cipher>"
		}
		return nil, &EncryptedPrivateKeyError{
			Algorithm: legacyPEMAlgorithms[block.Type],
			// OpenSSL always derives the key with EVP_BytesToKey, MD5, 1 iteration, salted with the IV
			Encryption: fmt.Sprintf("OpenSSL legacy PEM: %s, key from EVP_BytesToKey-MD5 (1 iteration)", cipher),
		}
	}

	var key any
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		key, err = parsePKCS8(block.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	case "DSA PRIVATE KEY":
		key, err = parseOpenSSLDSA(block.Bytes)
	case "OPENSSH PRIVATE KEY":
		key, err = ssh.ParseRawPrivateKey(pem.EncodeToMemory(block))
		if missing, ok := errors.AsType[*ssh.PassphraseMissingError](err); ok {
			var pub crypto.PublicKey
			if c, ok := missing.PublicKey.(ssh.CryptoPublicKey); ok {
				pub = c.CryptoPublicKey()
			}
			enc, err := openSSHEncryption(block.Bytes)
			if err != nil {
				return nil, err
			}
			return nil, &EncryptedPrivateKeyError{PublicKey: pub, Encryption: enc}
		}
	case "ENCRYPTED PRIVATE KEY":
		enc, err := pkcs8Encryption(block.Bytes)
		if err != nil {
			return nil, err
		}
		return nil, &EncryptedPrivateKeyError{Encryption: enc}
	default:
		return nil, fmt.Errorf("unsupported private key PEM block type: %s", block.Type)
	}
	if err != nil {
		return nil, err
	}

	if k, ok := key.(*ed25519.PrivateKey); ok { // x/crypto/ssh returns a pointer; x509 doesn't
		key = *k
	}
	priv, ok := key.(PrivateKey)
	if !ok {
		return nil, fmt.Errorf("unsupported private key type: %T", key)
	}
	return priv, nil
}

// pkcs8 is PKCS#8's OneAsymmetricKey (RFC 5958 2)
type pkcs8 struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
	Attributes asn1.RawValue  `asn1:"optional,tag:0"`
	PublicKey  asn1.BitString `asn1:"optional,tag:1"`
}

var oidsMLDSA = []asn1.ObjectIdentifier{
	{2, 16, 840, 1, 101, 3, 4, 3, 17}, // ML-DSA-44
	{2, 16, 840, 1, 101, 3, 4, 3, 18}, // ML-DSA-65
	{2, 16, 840, 1, 101, 3, 4, 3, 19}, // ML-DSA-87
}

// parsePKCS8 is x509.ParsePKCS8PrivateKey, plus DSA keys, and ML-DSA keys holding both the seed and the expanded key (OpenSSL's default), which Go rejects
func parsePKCS8(der []byte) (any, error) {
	var info pkcs8
	wellFormed := unmarshalAll(der, &info) == nil
	if wellFormed && info.Algorithm.Algorithm.Equal(oidDSA) {
		return parseDSAPKCS8(info)
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err == nil {
		return key, nil
	}
	if seedOnly, ok := mldsaSeedOnly(der); ok {
		return x509.ParsePKCS8PrivateKey(seedOnly)
	}
	if !wellFormed {
		return nil, err
	}
	name, unsupported := keyAlgorithm(info.Algorithm, nil, info.PrivateKey)
	// The expanded key alone is a valid encoding (RFC 9881 6), but crypto/mldsa makes keys only from the seed
	if slices.ContainsFunc(oidsMLDSA, info.Algorithm.Algorithm.Equal) && len(info.PrivateKey) != 0 && info.PrivateKey[0] == 0x04 {
		unsupported = "private keys without their seed are " + NotSupportedByGo
	}
	if unsupported == "" {
		return nil, err
	}
	unsupportedErr := &UnsupportedKeyAlgorithmError{Algorithm: name, Unsupported: unsupported}
	if info.PublicKey.BitLength != 0 {
		if spkiDER, err := asn1.Marshal(spki{info.Algorithm, info.PublicKey}); err == nil {
			unsupportedErr.SPKIFingerprint = sha256Base64(spkiDER)
		}
	}
	return nil, unsupportedErr
}

// mldsaSeedOnly re-encodes an ML-DSA PKCS#8 key that holds both the seed and the expanded key (RFC 9881 6) as seed-only, which Go accepts.
// The key is derived from the seed; the expanded key isn't checked against it.
func mldsaSeedOnly(der []byte) ([]byte, bool) {
	var info pkcs8
	if unmarshalAll(der, &info) != nil || !slices.ContainsFunc(oidsMLDSA, info.Algorithm.Algorithm.Equal) {
		return nil, false
	}
	var both struct {
		Seed        []byte
		ExpandedKey []byte
	}
	if unmarshalAll(info.PrivateKey, &both) != nil || len(both.Seed) != mldsa.PrivateKeySize {
		return nil, false
	}
	seedOnly, err := asn1.Marshal(struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}{0, info.Algorithm, append([]byte{0x80, mldsa.PrivateKeySize}, both.Seed...)}) // [0] IMPLICIT OCTET STRING
	return seedOnly, err == nil
}

var legacyPEMAlgorithms = map[string]string{
	"RSA PRIVATE KEY": "RSA",
	"EC PRIVATE KEY":  "ECDSA", // As named by PublicKeyInfo; SEC1 keys are parsed as ECDSA
	"DSA PRIVATE KEY": "DSA",
}

// openSSHEncryption describes an encrypted OpenSSH private key's encryption, from its cleartext header (openssh-key-v1, see OpenSSH's PROTOCOL.key)
func openSSHEncryption(der []byte) (string, error) {
	const magic = "openssh-key-v1\x00"
	if !bytes.HasPrefix(der, []byte(magic)) {
		return "", errors.New("not an openssh-key-v1 private key")
	}
	var hdr struct {
		CipherName string
		KDFName    string
		KDFOptions string
		Rest       []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(der[len(magic):], &hdr); err != nil {
		return "", err
	}
	if hdr.KDFName != "bcrypt" {
		return fmt.Sprintf("OpenSSH: %s, key from %s", hdr.CipherName, hdr.KDFName), nil
	}
	var opts struct {
		Salt   string
		Rounds uint32
	}
	if err := ssh.Unmarshal([]byte(hdr.KDFOptions), &opts); err != nil {
		return "", err
	}
	return fmt.Sprintf("OpenSSH: %s, key from bcrypt-pbkdf (%d rounds)", hdr.CipherName, opts.Rounds), nil
}

// ASN.1 structures of encrypted PKCS#8 (RFC 5958 3, RFC 8018 6 and A, RFC 7914 7)
type pkcs8EncryptedPrivateKeyInfo struct {
	Algorithm     pkix.AlgorithmIdentifier
	EncryptedData []byte
}
type pbes2Params struct {
	KDF    pkix.AlgorithmIdentifier
	Cipher pkix.AlgorithmIdentifier
}
type pbkdf2Params struct {
	Salt       []byte
	Iterations int
	KeyLength  int                      `asn1:"optional"`
	PRF        pkix.AlgorithmIdentifier `asn1:"optional"` // Default HMAC-SHA1
}
type scryptParams struct {
	Salt      []byte
	N         int
	R         int
	P         int
	KeyLength int `asn1:"optional"`
}
type pbes1Params struct { // Also PKCS#12 PBE's (RFC 7292 C)
	Salt       []byte
	Iterations int
}

const (
	oidPBES2  = "1.2.840.113549.1.5.13"
	oidPBKDF2 = "1.2.840.113549.1.5.12"
	oidScrypt = "1.3.6.1.4.1.11591.4.11"
)

// PBES1 and PKCS#12 PBE schemes, which each fix the cipher and KDF
var pbes1Schemes = map[string]string{
	"1.2.840.113549.1.5.3":    "PBES1: DES-CBC, key from PBKDF1-MD5",
	"1.2.840.113549.1.5.6":    "PBES1: RC2-CBC, key from PBKDF1-MD5",
	"1.2.840.113549.1.5.10":   "PBES1: DES-CBC, key from PBKDF1-SHA1",
	"1.2.840.113549.1.5.11":   "PBES1: RC2-CBC, key from PBKDF1-SHA1",
	"1.2.840.113549.1.12.1.1": "PKCS#12 PBE: RC4-128, key from PKCS#12-KDF-SHA1",
	"1.2.840.113549.1.12.1.2": "PKCS#12 PBE: RC4-40, key from PKCS#12-KDF-SHA1",
	"1.2.840.113549.1.12.1.3": "PKCS#12 PBE: 3DES-CBC (3-key), key from PKCS#12-KDF-SHA1",
	"1.2.840.113549.1.12.1.4": "PKCS#12 PBE: 3DES-CBC (2-key), key from PKCS#12-KDF-SHA1",
	"1.2.840.113549.1.12.1.5": "PKCS#12 PBE: RC2-128-CBC, key from PKCS#12-KDF-SHA1",
	"1.2.840.113549.1.12.1.6": "PKCS#12 PBE: RC2-40-CBC, key from PKCS#12-KDF-SHA1",
}
var pbes2Ciphers = map[string]string{
	"2.16.840.1.101.3.4.1.2":  "AES-128-CBC",
	"2.16.840.1.101.3.4.1.22": "AES-192-CBC",
	"2.16.840.1.101.3.4.1.42": "AES-256-CBC",
	"2.16.840.1.101.3.4.1.6":  "AES-128-GCM",
	"2.16.840.1.101.3.4.1.26": "AES-192-GCM",
	"2.16.840.1.101.3.4.1.46": "AES-256-GCM",
	"1.2.840.113549.3.7":      "3DES-CBC",
	"1.3.14.3.2.7":            "DES-CBC",
	"1.2.840.113549.3.2":      "RC2-CBC",
}
var pbkdf2PRFs = map[string]string{
	"1.2.840.113549.2.7":  "HMAC-SHA1",
	"1.2.840.113549.2.8":  "HMAC-SHA224",
	"1.2.840.113549.2.9":  "HMAC-SHA256",
	"1.2.840.113549.2.10": "HMAC-SHA384",
	"1.2.840.113549.2.11": "HMAC-SHA512",
}

// oidName looks up oid in names, falling back to its dotted form
func oidName(oid asn1.ObjectIdentifier, names map[string]string) string {
	if name, ok := names[oid.String()]; ok {
		return name
	}
	return oid.String()
}

// unmarshalAll is asn1.Unmarshal, rejecting trailing data
func unmarshalAll(der []byte, out any) error {
	rest, err := asn1.Unmarshal(der, out)
	if err == nil && len(rest) != 0 {
		err = errors.New("trailing data after ASN.1 structure")
	}
	return err
}

// pkcs8Encryption describes an encrypted PKCS#8 private key's encryption, from its cleartext AlgorithmIdentifier
func pkcs8Encryption(der []byte) (string, error) {
	var info pkcs8EncryptedPrivateKeyInfo
	if err := unmarshalAll(der, &info); err != nil {
		return "", err
	}
	scheme := info.Algorithm.Algorithm.String()

	if scheme == oidPBES2 {
		var params pbes2Params
		if err := unmarshalAll(info.Algorithm.Parameters.FullBytes, &params); err != nil {
			return "", err
		}
		var kdf string
		switch params.KDF.Algorithm.String() {
		case oidPBKDF2:
			var p pbkdf2Params
			if err := unmarshalAll(params.KDF.Parameters.FullBytes, &p); err != nil {
				return "", err
			}
			prf := "HMAC-SHA1"
			if len(p.PRF.Algorithm) != 0 {
				prf = oidName(p.PRF.Algorithm, pbkdf2PRFs)
			}
			kdf = fmt.Sprintf("PBKDF2-%s (%d iterations)", prf, p.Iterations)
		case oidScrypt:
			var p scryptParams
			if err := unmarshalAll(params.KDF.Parameters.FullBytes, &p); err != nil {
				return "", err
			}
			kdf = fmt.Sprintf("scrypt (N=%d, r=%d, p=%d)", p.N, p.R, p.P)
		default:
			kdf = params.KDF.Algorithm.String()
		}
		return fmt.Sprintf("PKCS#8 PBES2: %s, key from %s", oidName(params.Cipher.Algorithm, pbes2Ciphers), kdf), nil
	}

	if name, ok := pbes1Schemes[scheme]; ok {
		var p pbes1Params
		if err := unmarshalAll(info.Algorithm.Parameters.FullBytes, &p); err != nil {
			return "", err
		}
		return fmt.Sprintf("PKCS#8 %s (%d iterations)", name, p.Iterations), nil
	}

	return "PKCS#8 " + scheme, nil
}

// SPKIFingerprint is the base64 SHA-256 of key's DER-encoded SubjectPublicKeyInfo, ie curl's --pinnedpubkey sha256//<this>.
// Equivalent to: openssl pkey -pubout -outform DER | openssl dgst -sha256 -binary | base64
func SPKIFingerprint(key crypto.PublicKey) (string, error) {
	var der []byte
	var err error
	if dsaKey, ok := key.(*DSAPublicKey); ok {
		der, err = dsaSPKI(dsaKey)
	} else {
		der, err = x509.MarshalPKIXPublicKey(key)
	}
	if err != nil {
		return "", err
	}
	return sha256Base64(der), nil
}

// SSHFingerprint is key's OpenSSH SHA256 fingerprint, as printed by ssh-keygen -l.
// Errors for key types SSH can't represent, eg X25519, ECDSA:P-224. ML-DSA is supported, per draft-sfluhrer-ssh-mldsa.
func SSHFingerprint(key crypto.PublicKey) (string, error) {
	if dsaKey, ok := key.(*DSAPublicKey); ok {
		// ssh-dss wire format (RFC 4253 6.6); x/crypto/ssh's DSA support is deprecated
		wire := ssh.Marshal(struct {
			Name       string
			P, Q, G, Y *big.Int
		}{"ssh-dss", dsaKey.P, dsaKey.Q, dsaKey.G, dsaKey.Y})
		sum := sha256.Sum256(wire)
		return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), nil
	}
	sshKey, err := ssh.NewPublicKey(key)
	if err != nil {
		return "", err
	}
	return ssh.FingerprintSHA256(sshKey), nil
}

func ParseCertificateRequest(bytes []byte) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode(bytes)
	if block == nil {
		return nil, errors.New("file does not contain PEM-encoded data")
	}

	return x509.ParseCertificateRequest(block.Bytes)
}

func ParseCertificate(bytes []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(bytes)
	if block == nil {
		return nil, errors.New("file does not contain PEM-encoded data")
	}

	return x509.ParseCertificate(block.Bytes)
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
