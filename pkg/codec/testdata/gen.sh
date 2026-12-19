#!/usr/bin/env bash
# Regenerates the PEM test fixtures in this directory. Needs OpenSSL >= 3.5 (for ML-DSA and ML-KEM).
# The fixtures are committed: tests don't run this. Validity periods are long so the fixtures don't expire.
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
days=36500

# A CA and a leaf it issued, used by the CRL, PKCS#7, and CMS fixtures
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$tmp/ca.key" -out ca.pem -subj "/CN=Test CA" -days $days 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$tmp/leaf.key" -out "$tmp/leaf.csr" -subj "/CN=leaf.example" 2>/dev/null
openssl x509 -req -in "$tmp/leaf.csr" -CA ca.pem -CAkey "$tmp/ca.key" -out leaf.pem -days $days -set_serial 0x1001 -extfile <(printf 'subjectAltName=DNS:leaf.example\n') 2>/dev/null

# Old labels for a cert and a CSR
sed 's/ CERTIFICATE-----/ X509 CERTIFICATE-----/' leaf.pem >x509-certificate.pem
sed 's/ CERTIFICATE REQUEST-----/ NEW CERTIFICATE REQUEST-----/' "$tmp/leaf.csr" >new-certificate-request.pem

# OpenSSL "trusted certificate": the cert followed by trust settings
openssl x509 -in ca.pem -trustout -addtrust serverAuth -addtrust clientAuth -addreject emailProtection -setalias "My CA" -out trusted-certificate.pem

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
openssl ca -config "$tmp/ca.cnf" -gencrl -cert ca.pem -keyfile "$tmp/ca.key" -out crl.pem 2>/dev/null

# PKCS#7 certs-only bundle (leaf, CA, and the CRL), and CMS signed and enveloped data
openssl crl2pkcs7 -in crl.pem -certfile leaf.pem -certfile ca.pem -out pkcs7.pem
echo hello >"$tmp/msg"
openssl cms -sign -nodetach -in "$tmp/msg" -signer leaf.pem -inkey "$tmp/leaf.key" -certfile ca.pem -outform PEM -out cms-signed.pem
openssl cms -sign -in "$tmp/msg" -signer leaf.pem -inkey "$tmp/leaf.key" -outform PEM -out cms-signed-detached.pem
openssl cms -encrypt -in "$tmp/msg" -aes256 -outform PEM -out cms-enveloped.pem leaf.pem
openssl cms -sign -in "$tmp/msg" -signer leaf.pem -inkey "$tmp/leaf.key" -outform PEM -stream -out cms-signed-ber.pem # BER, indefinite lengths

# Domain parameters
openssl ecparam -genkey -name prime256v1 -out ec-params-and-key.pem # EC PARAMETERS then EC PRIVATE KEY, as ecparam writes them
openssl ecparam -name secp256k1 -out ec-params-secp256k1.pem
openssl ecparam -name prime256v1 -param_enc explicit -out ec-params-explicit.pem
openssl genpkey -genparam -algorithm DH -pkeyopt group:ffdhe2048 -out dh-params-ffdhe2048.pem 2>/dev/null
openssl dhparam -out dh-params-512.pem 512 2>/dev/null
openssl genpkey -genparam -algorithm DHX -pkeyopt dh_rfc5114:3 -out dh-params-x942.pem 2>/dev/null
openssl dsaparam -out dsa-params.pem 1024 2>/dev/null

# Keys
openssl genpkey -algorithm rsa -pkeyopt rsa_keygen_bits:2048 -out "$tmp/rsa.key" 2>/dev/null
openssl rsa -in "$tmp/rsa.key" -RSAPublicKey_out -out rsa-public-key-pkcs1.pem 2>/dev/null
openssl rsa -in "$tmp/rsa.key" -pubout -out rsa-public-key-pkix.pem 2>/dev/null
openssl gendsa -out "$tmp/dsa.key" dsa-params.pem 2>/dev/null
openssl pkey -in "$tmp/dsa.key" -traditional -out dsa-private-key.pem
openssl pkey -in "$tmp/dsa.key" -pubout -out dsa-public-key.pem
openssl pkey -in "$tmp/dsa.key" -out dsa-private-key-pkcs8.pem
# Reference DSA fingerprints, from OpenSSL and OpenSSH: SPKI SHA-256, then OpenSSH SHA256
{
	openssl pkey -pubin -in dsa-public-key.pem -outform DER | openssl dgst -sha256 -binary | base64
	ssh-keygen -l -f <(ssh-keygen -i -m PKCS8 -f dsa-public-key.pem) | cut -d' ' -f2
} >dsa-public-key.fingerprints
openssl genpkey -algorithm ML-DSA-44 -out mldsa44-both.pem # OpenSSL's default: seed and expanded key
openssl pkey -in mldsa44-both.pem -provparam ml-dsa.output_formats=seed-only -out mldsa44-seed.pem
openssl pkey -in mldsa44-both.pem -provparam ml-dsa.output_formats=priv-only -out mldsa44-expanded.pem
openssl pkey -in mldsa44-both.pem -pubout -out mldsa44-public-key.pem
# Algorithms Go doesn't support
openssl genpkey -algorithm ed448 -out ed448-private-key.pem
openssl pkey -in ed448-private-key.pem -pubout -out ed448-public-key.pem
openssl genpkey -algorithm x448 -out "$tmp/x448.key"
openssl pkey -in "$tmp/x448.key" -pubout -out x448-public-key.pem
openssl genpkey -algorithm ML-KEM-768 -out mlkem768-private-key.pem
openssl pkey -in mlkem768-private-key.pem -pubout -out mlkem768-public-key.pem
openssl genpkey -algorithm rsa-pss -pkeyopt rsa_keygen_bits:2048 -out "$tmp/rsapss.key" 2>/dev/null
openssl pkey -in "$tmp/rsapss.key" -pubout -out rsapss-public-key.pem
openssl genpkey -algorithm ec -pkeyopt ec_paramgen_curve:secp256k1 -out "$tmp/k1.key"
openssl pkey -in "$tmp/k1.key" -pubout -out secp256k1-public-key.pem
