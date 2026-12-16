#!/usr/bin/env bash
# Generates throwaway PKIs for testing http-log and print-cert against each other. Re-run to regenerate.
#
# out/tls: server and client hierarchies, each root CA -> intermediate CA -> leaf
#   server-cert.pem is valid for example.com, localhost, 127.0.0.1, ::1
#   *-cert-bundle.pem is leaf + intermediate, ie what to serve/present
# out/jwt: an RS256 signing key, its public key as PEM and JWKS, and some tokens
#   valid.jwt, expired.jwt, bad-signature.jwt (signed by a different key)

set -euo pipefail

OPENSSL=$(which openssl)
# Avoid ancient system openssl on mac, if available (produces certs with deprecated old algos that are rejected)
for o in /opt/homebrew/opt/openssl/bin/openssl /usr/local/opt/openssl/bin/openssl; do
	[ -x "$o" ] && OPENSSL=$o && break
done

cd "$(dirname "$0")"
rm -rf out
mkdir -p out/tls out/jwt

CA_DAYS=3650
LEAF_DAYS=825 # macOS rejects longer-lived TLS leaf certs, even from private CAs

# $1: name, $2: CN
root_ca() {
	$OPENSSL req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days $CA_DAYS \
		-subj "/O=http-log test/CN=$2" \
		-addext "basicConstraints=critical,CA:TRUE" \
		-addext "keyUsage=critical,keyCertSign,cRLSign" \
		-keyout "$1-key.pem" -out "$1-cert.pem" 2>/dev/null
}

# $1: name, $2: CN, $3: issuer name, $4: days, $5: extensions
issue() {
	$OPENSSL req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
		-subj "/O=http-log test/CN=$2" \
		-keyout "$1-key.pem" -out "$1-csr.pem" 2>/dev/null
	$OPENSSL x509 -req -in "$1-csr.pem" -CA "$3-cert.pem" -CAkey "$3-key.pem" -CAcreateserial -days "$4" \
		-extfile <(printf '%b' "$5") -out "$1-cert.pem" 2>/dev/null
	rm "$1-csr.pem"
}

INT_EXT='basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n'

pushd out/tls >/dev/null

root_ca server-ca "Test Server Root CA"
issue server-int "Test Server Intermediate CA" server-ca $CA_DAYS "$INT_EXT"
issue server "Test Server" server-int $LEAF_DAYS 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:example.com,DNS:localhost,IP:127.0.0.1,IP:::1\n'
cat server-cert.pem server-int-cert.pem >server-cert-bundle.pem

root_ca client-ca "Test Client Root CA"
issue client-int "Test Client Intermediate CA" client-ca $CA_DAYS "$INT_EXT"
issue client "Test Client" client-int $LEAF_DAYS 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName=email:test-client@example.com,URI:spiffe://example.com/test-client\n'
cat client-cert.pem client-int-cert.pem >client-cert-bundle.pem

rm -f ./*.srl
$OPENSSL verify -CAfile server-ca-cert.pem -untrusted server-int-cert.pem server-cert.pem >/dev/null
$OPENSSL verify -CAfile client-ca-cert.pem -untrusted client-int-cert.pem client-cert.pem >/dev/null

popd >/dev/null

pushd out/jwt >/dev/null

b64url() { $OPENSSL base64 -A | tr '+/' '-_' | tr -d '='; }

$OPENSSL genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out signing-key.pem 2>/dev/null
$OPENSSL pkey -in signing-key.pem -pubout -out public.pem
$OPENSSL genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out other-key.pem 2>/dev/null

n=$($OPENSSL rsa -pubin -in public.pem -noout -modulus | cut -d= -f2 | xxd -r -p | b64url)
e=AQAB # 65537, openssl's default
# RFC 7638 thumbprint: SHA-256 of the required members, in lexical order, no whitespace
kid=$(printf '{"e":"%s","kty":"RSA","n":"%s"}' "$e" "$n" | $OPENSSL dgst -sha256 -binary | b64url)
printf '{"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":"%s","n":"%s","e":"%s"}]}\n' "$kid" "$n" "$e" >public.jwks

# $1: key, $2: iat, $3: exp
jwt() {
	local h p
	h=$(printf '{"alg":"RS256","typ":"JWT","kid":"%s"}' "$kid" | b64url)
	p=$(printf '{"iss":"https://issuer.example.com","sub":"test-user","aud":"http-log","email":"test-user@example.com","jti":"%s","iat":%d,"nbf":%d,"exp":%d}' \
		"$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')" "$2" "$2" "$3" | b64url)
	printf '%s.%s.%s\n' "$h" "$p" "$(printf '%s.%s' "$h" "$p" | $OPENSSL dgst -sha256 -sign "$1" -binary | b64url)"
}

now=$(date +%s)
day=86400
jwt signing-key.pem "$now" $((now + 365 * day)) >valid.jwt
jwt signing-key.pem $((now - 2 * day)) $((now - day)) >expired.jwt
jwt other-key.pem "$now" $((now + 365 * day)) >bad-signature.jwt
rm other-key.pem

popd >/dev/null

echo "Wrote $(pwd)/out"
