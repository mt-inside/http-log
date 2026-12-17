package codec

import (
	"crypto"
	"fmt"
	"os"
	"path/filepath"

	"github.com/golang-jwt/jwt/v5"

	"github.com/mt-inside/go-jwks"
	"github.com/mt-inside/go-jwks/jwtmldsa"
)

// LoadJWTValidationKey reads a public key for validating JWT signatures. The format is determined by the file extension: .jwks, .jwk, else PEM.
// If a JWKS has >1 key, an arbitrary one is used, and warning says which.
func LoadJWTValidationKey(path string) (key crypto.PublicKey, warning string, err error) {
	bytes, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}

	switch filepath.Ext(path) {
	case ".jwks":
		keys, err := jwks.JWKS2KeysMap(bytes)
		if err != nil {
			return nil, "", err
		}
		for kid, k := range keys {
			if len(keys) > 1 {
				warning = fmt.Sprintf("JWKS contains >1 key; randomly using key id %s", kid)
			}
			return k, warning, nil
		}
		return nil, "", fmt.Errorf("JWKS contains no keys")
	case ".jwk":
		key, err = jwks.JWK2Key(bytes)
		return key, "", err
	default:
		key, err = ParsePublicKey(bytes)
		return key, "", err
	}
}

func JWTSignatureInfo(token *jwt.Token) (sigAlgo, hashAlgo string) {

	switch method := token.Method.(type) {
	case *jwt.SigningMethodHMAC:
		sigAlgo = method.Name
		hashAlgo = method.Hash.String()
	case *jwt.SigningMethodRSA:
		sigAlgo = method.Name
		hashAlgo = method.Hash.String()
	case *jwt.SigningMethodRSAPSS:
		sigAlgo = method.Name
		hashAlgo = method.Hash.String()
	case *jwt.SigningMethodECDSA:
		sigAlgo = method.Name
		hashAlgo = method.Hash.String()
		// .CurveBits is in the name, .KeySize is that in bytes
	case *jwt.SigningMethodEd25519:
		sigAlgo = method.Alg()
		hashAlgo = "?"
	case *jwtmldsa.SigningMethodMLDSA:
		sigAlgo = method.Alg()
		hashAlgo = "?"
	}

	return
}
