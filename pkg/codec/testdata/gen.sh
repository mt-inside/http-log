#!/usr/bin/env bash
# Makes a PEM file of every kind of object that pemfile.Describe renders, into directory $1 (default: this one, where they're test fixtures).
# Also used by pki/mkpki.sh, for out/misc. Needs OpenSSL >= 3.5 (for ML-DSA and ML-KEM); $OPENSSL, if set, is the openssl to use.
# The fixtures are committed: tests don't run this. Validity periods are long so the fixtures don't expire. Passphrases are "password".
set -euo pipefail
OPENSSL=${OPENSSL:-openssl}
out=${1:-$(dirname "$0")}
mkdir -p "$out"
cd "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
days=36500

# A CA and a leaf it issued, used by the CRL, PKCS#7, and CMS fixtures
$OPENSSL req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$tmp/ca.key" -out ca.pem -subj "/CN=Test CA" -days $days 2>/dev/null
$OPENSSL req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$tmp/leaf.key" -out "$tmp/leaf.csr" -subj "/CN=leaf.example" 2>/dev/null
$OPENSSL x509 -req -in "$tmp/leaf.csr" -CA ca.pem -CAkey "$tmp/ca.key" -out leaf.pem -days $days -set_serial 0x1001 -extfile <(printf 'subjectAltName=DNS:leaf.example\n') 2>/dev/null

# Old labels for a cert and a CSR
sed 's/ CERTIFICATE-----/ X509 CERTIFICATE-----/' leaf.pem >x509-certificate.pem
sed 's/ CERTIFICATE REQUEST-----/ NEW CERTIFICATE REQUEST-----/' "$tmp/leaf.csr" >new-certificate-request.pem

# OpenSSL "trusted certificate": the cert followed by trust settings
$OPENSSL x509 -in ca.pem -trustout -addtrust serverAuth -addtrust clientAuth -addreject emailProtection -setalias "My CA" -out trusted-certificate.pem

# CRL from the CA, revoking two serials (one with a reason), via a minimal openssl ca setup
mkdir "$tmp/ca"
touch "$tmp/ca/index.txt"
cat >"$tmp/ca.cnf" <<CNF
[ca]
default_ca = test
[test]
database = $tmp/ca/index.txt
crlnumber = $tmp/ca/crlnumber
default_md = sha256
default_crl_days = $days
CNF
echo 05 >"$tmp/ca/crlnumber"
printf 'R\t491231235959Z\t250102030405Z,keyCompromise\t1001\tunknown\t/CN=leaf.example\n' >>"$tmp/ca/index.txt"
printf 'R\t491231235959Z\t250203040506Z\t2002\tunknown\t/CN=other.example\n' >>"$tmp/ca/index.txt"
$OPENSSL ca -config "$tmp/ca.cnf" -gencrl -cert ca.pem -keyfile "$tmp/ca.key" -out crl.pem 2>/dev/null

# PKCS#7 certs-only bundle (leaf, CA, and the CRL), and CMS signed and enveloped data
$OPENSSL crl2pkcs7 -in crl.pem -certfile leaf.pem -certfile ca.pem -out pkcs7.pem
echo hello >"$tmp/msg"
$OPENSSL cms -sign -nodetach -in "$tmp/msg" -signer leaf.pem -inkey "$tmp/leaf.key" -certfile ca.pem -outform PEM -out cms-signed.pem
$OPENSSL cms -sign -in "$tmp/msg" -signer leaf.pem -inkey "$tmp/leaf.key" -outform PEM -out cms-signed-detached.pem
$OPENSSL cms -encrypt -in "$tmp/msg" -aes256 -outform PEM -out cms-enveloped.pem leaf.pem
$OPENSSL cms -sign -in "$tmp/msg" -signer leaf.pem -inkey "$tmp/leaf.key" -outform PEM -stream -out cms-signed-ber.pem # BER, indefinite lengths

# Domain parameters
$OPENSSL ecparam -genkey -name prime256v1 -out ec-params-and-key.pem # EC PARAMETERS then EC PRIVATE KEY, as ecparam writes them
$OPENSSL ecparam -name secp256k1 -out ec-params-secp256k1.pem
$OPENSSL ecparam -name prime256v1 -param_enc explicit -out ec-params-explicit.pem
$OPENSSL genpkey -genparam -algorithm DH -pkeyopt group:ffdhe2048 -out dh-params-ffdhe2048.pem 2>/dev/null
$OPENSSL dhparam -out dh-params-512.pem 512 2>/dev/null
$OPENSSL genpkey -genparam -algorithm DHX -pkeyopt dh_rfc5114:3 -out dh-params-x942.pem 2>/dev/null
$OPENSSL dsaparam -out dsa-params.pem 1024 2>/dev/null

# Keys
$OPENSSL genpkey -algorithm rsa -pkeyopt rsa_keygen_bits:2048 -out "$tmp/rsa.key" 2>/dev/null
$OPENSSL rsa -in "$tmp/rsa.key" -RSAPublicKey_out -out rsa-public-key-pkcs1.pem 2>/dev/null
$OPENSSL rsa -in "$tmp/rsa.key" -pubout -out rsa-public-key-pkix.pem 2>/dev/null
$OPENSSL pkey -in "$tmp/rsa.key" -out rsa-private-key-pkcs8.pem
$OPENSSL pkey -in "$tmp/rsa.key" -traditional -out rsa-private-key-pkcs1.pem
$OPENSSL pkey -in "$tmp/rsa.key" -aes256 -passout pass:password -out rsa-private-key-pkcs8-encrypted.pem             # PBES2
$OPENSSL pkey -in "$tmp/rsa.key" -traditional -aes128 -passout pass:password -out rsa-private-key-pkcs1-encrypted.pem # Legacy PEM encryption
$OPENSSL genpkey -algorithm ec -pkeyopt ec_paramgen_curve:P-384 2>/dev/null | $OPENSSL pkey -traditional -out ec-private-key-sec1.pem
$OPENSSL genpkey -algorithm x25519 -out x25519-private-key.pem
$OPENSSL pkey -in x25519-private-key.pem -pubout -out x25519-public-key.pem
ssh-keygen -q -t ed25519 -N '' -C '' -f "$tmp/ssh" && mv "$tmp/ssh" openssh-private-key.pem
ssh-keygen -q -t ed25519 -N password -C '' -f "$tmp/ssh-enc" && mv "$tmp/ssh-enc" openssh-private-key-encrypted.pem
$OPENSSL gendsa -out "$tmp/dsa.key" dsa-params.pem 2>/dev/null
$OPENSSL pkey -in "$tmp/dsa.key" -traditional -out dsa-private-key.pem
$OPENSSL pkey -in "$tmp/dsa.key" -pubout -out dsa-public-key.pem
$OPENSSL pkey -in "$tmp/dsa.key" -out dsa-private-key-pkcs8.pem
# Reference DSA fingerprints, from OpenSSL and OpenSSH: SPKI SHA-256, then OpenSSH SHA256
{
	$OPENSSL pkey -pubin -in dsa-public-key.pem -outform DER | $OPENSSL dgst -sha256 -binary | base64
	ssh-keygen -l -f <(ssh-keygen -i -m PKCS8 -f dsa-public-key.pem) | cut -d' ' -f2
} >dsa-public-key.fingerprints
$OPENSSL genpkey -algorithm ML-DSA-44 -out mldsa44-both.pem # OpenSSL's default: seed and expanded key
$OPENSSL pkey -in mldsa44-both.pem -provparam ml-dsa.output_formats=seed-only -out mldsa44-seed.pem
$OPENSSL pkey -in mldsa44-both.pem -provparam ml-dsa.output_formats=priv-only -out mldsa44-expanded.pem
$OPENSSL pkey -in mldsa44-both.pem -pubout -out mldsa44-public-key.pem
# Algorithms Go doesn't support
$OPENSSL genpkey -algorithm ed448 -out ed448-private-key.pem
$OPENSSL pkey -in ed448-private-key.pem -pubout -out ed448-public-key.pem
$OPENSSL genpkey -algorithm x448 -out "$tmp/x448.key"
$OPENSSL pkey -in "$tmp/x448.key" -pubout -out x448-public-key.pem
$OPENSSL genpkey -algorithm ML-KEM-768 -out mlkem768-private-key.pem
$OPENSSL pkey -in mlkem768-private-key.pem -pubout -out mlkem768-public-key.pem
$OPENSSL genpkey -algorithm rsa-pss -pkeyopt rsa_keygen_bits:2048 -out "$tmp/rsapss.key" 2>/dev/null
$OPENSSL pkey -in "$tmp/rsapss.key" -pubout -out rsapss-public-key.pem
$OPENSSL genpkey -algorithm ec -pkeyopt ec_paramgen_curve:secp256k1 -out "$tmp/k1.key"
$OPENSSL pkey -in "$tmp/k1.key" -pubout -out secp256k1-public-key.pem

# Certificates, CSRs, and a CRL with algorithms Go doesn't support, in the key, the signature, or both
cert() { # $1: name, $2...: openssl req -x509 args to make the key
	local name=$1
	shift
	$OPENSSL req -x509 "$@" -nodes -keyout "$tmp/$name.key" -out "$name-cert.pem" -subj "/CN=$name" -days $days 2>/dev/null
}
cert ed448 -newkey ed448 # Key and signature
$OPENSSL req -new -key "$tmp/ed448.key" -subj "/CN=ed448" -out ed448-csr.pem
$OPENSSL x509 -req -in "$tmp/leaf.csr" -CA ed448-cert.pem -CAkey "$tmp/ed448.key" -out ed448-signed-leaf-cert.pem -days $days -set_serial 0x3001 2>/dev/null # Signature only
$OPENSSL ca -config "$tmp/ca.cnf" -gencrl -cert ed448-cert.pem -keyfile "$tmp/ed448.key" -out ed448-crl.pem 2>/dev/null
cert secp256k1 -newkey ec -pkeyopt ec_paramgen_curve:secp256k1 # Go can't parse these at all
$OPENSSL req -new -key "$tmp/secp256k1.key" -subj "/CN=secp256k1" -out secp256k1-csr.pem
cert ec-explicit -newkey ec -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:explicit # Likewise
cert slhdsa -newkey SLH-DSA-SHA2-128f
cert rsapss -newkey rsa-pss -pkeyopt rsa_keygen_bits:2048
cert mldsa-ca -newkey ML-DSA-44
$OPENSSL x509 -new -force_pubkey mlkem768-public-key.pem -subj "/CN=mlkem" -CA mldsa-ca-cert.pem -CAkey "$tmp/mldsa-ca.key" -days $days -out mlkem-cert.pem # KEM keys can't self-sign
cert dsa -key "$tmp/dsa.key"
