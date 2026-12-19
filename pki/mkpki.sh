#!/usr/bin/env bash
# Generates throwaway PKIs for testing http-log and print-cert against each other. Re-run to regenerate.
#
# out/tls/<algo>: server and client hierarchies, each root CA -> intermediate CA -> leaf, all with <algo> keys
#   algos: rsa (2048-bit), ecdsa-p384, ed25519, mldsa65
# out/tls/mixed: the same, but with an rsa root CA, ecdsa-p384 intermediate CA, and mldsa65 leaf
#   server-cert.pem is valid for example.com, localhost, 127.0.0.1, ::1
#   *-cert-bundle.pem is leaf + intermediate, ie what to serve/present
# out/jwt/<alg>: a signing key for JWS alg <alg>, its public key as PEM and JWKS, and some tokens
#   algs: rs256, es384, eddsa, ml-dsa-65
#   valid.jwt, expired.jwt, bad-signature.jwt (signed by a different key)
# out/local: standalone objects for print-cert's local-cert, all from one ecdsa-p384 key
#   key.pem: the private key then the public key, as two PEM blocks
#   csr.pem: a CSR signed by that key
#   openssh-key.pem: the same private key in OpenSSH format
#   openssh-key-encrypted.pem: the same, protected with passphrase "password" (OpenSSH's own scheme: bcrypt-pbkdf KDF, aes256-ctr by default)
# out/misc: one of every other kind of object local-cert renders, made by pkg/codec/testdata/gen.sh, which makes its test fixtures (see it for the list):
#   CRL, PKCS#7, CMS, OpenSSL trusted cert, old PEM labels, EC/DH/DSA parameters, keys in every format and algorithm,
#   and certs, CSRs, and a CRL with algorithms Go's crypto libraries don't support
#
# ML-DSA needs OpenSSL 3.5+; with older versions those directories, and out/misc, are skipped.

set -euo pipefail

OPENSSL=$(which openssl)
# Avoid ancient system openssl on mac, if available (produces certs with deprecated old algos that are rejected)
for o in /opt/homebrew/opt/openssl/bin/openssl /usr/local/opt/openssl/bin/openssl; do
	[ -x "$o" ] && OPENSSL=$o && break
done

cd "$(dirname "$0")"
rm -rf out
mkdir -p out/tls out/jwt out/local

HAVE_MLDSA=true
if ! $OPENSSL list -signature-algorithms 2>/dev/null | grep -q ML-DSA-65; then
	HAVE_MLDSA=false
	echo "WARNING: $($OPENSSL version) doesn't support ML-DSA (needs 3.5+); skipping ML-DSA PKIs" >&2
fi

# OpenSSL writes ML-DSA private keys as seed + expanded key by default; Go (crypto/x509) only accepts seed-only
MLDSA_SEED_ONLY=(-provparam ml-dsa.output_formats=seed-only)

b64url() { $OPENSSL base64 -A | tr '+/' '-_' | tr -d '='; }

# ===
# TLS
# ===

CA_DAYS=3650
LEAF_DAYS=825 # macOS rejects longer-lived TLS leaf certs, even from private CAs

# Sets NEWKEY (openssl req args to make a key) and DIGEST (signature hash; empty for algos that specify their own) for TLS algo $1
tls_algo() {
	case $1 in
	rsa)
		NEWKEY=(-newkey rsa:2048)
		DIGEST=(-sha256)
		;;
	ecdsa-p384)
		NEWKEY=(-newkey ec -pkeyopt ec_paramgen_curve:P-384)
		DIGEST=(-sha384)
		;;
	ed25519)
		NEWKEY=(-newkey ed25519)
		DIGEST=()
		;;
	mldsa65)
		NEWKEY=(-newkey ML-DSA-65 "${MLDSA_SEED_ONLY[@]}")
		DIGEST=()
		;;
	esac
}

# $1: name, $2: CN, $3: TLS algo
root_ca() {
	tls_algo "$3"
	$OPENSSL req -x509 "${NEWKEY[@]}" ${DIGEST[@]+"${DIGEST[@]}"} -noenc -days $CA_DAYS \
		-subj "/O=http-log test/CN=$2" \
		-addext "basicConstraints=critical,CA:TRUE" \
		-addext "keyUsage=critical,keyCertSign,cRLSign" \
		-keyout "$1-key.pem" -out "$1-cert.pem" 2>/dev/null
}

# $1: name, $2: CN, $3: TLS algo, $4: issuer name, $5: issuer's TLS algo, $6: days, $7: extensions
issue() {
	tls_algo "$5"
	local digest=(${DIGEST[@]+"${DIGEST[@]}"}) # The issuer's key makes the signature, so its algo determines the hash
	tls_algo "$3"
	$OPENSSL req -new "${NEWKEY[@]}" -noenc \
		-subj "/O=http-log test/CN=$2" \
		-keyout "$1-key.pem" -out "$1-csr.pem" 2>/dev/null
	$OPENSSL x509 -req ${digest[@]+"${digest[@]}"} -in "$1-csr.pem" -CA "$4-cert.pem" -CAkey "$4-key.pem" -CAcreateserial -days "$6" \
		-extfile <(printf '%b' "$7") -out "$1-cert.pem" 2>/dev/null
	rm "$1-csr.pem"
}

INT_EXT='basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n'

# Makes server and client hierarchies in out/tls/$1, with keys of TLS algo $2 for the root CA, $3 for the intermediate CA, and $4 for the leaf
tls_pki() {
	local dir=$1 root=$2 int=$3 leaf=$4
	mkdir out/tls/$dir
	pushd out/tls/$dir >/dev/null

	root_ca server-ca "Test Server Root CA ($dir)" $root
	issue server-int "Test Server Intermediate CA ($dir)" $int server-ca $root $CA_DAYS "$INT_EXT"
	issue server "Test Server ($dir)" $leaf server-int $int $LEAF_DAYS 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:example.com,DNS:localhost,IP:127.0.0.1,IP:::1\n'
	cat server-cert.pem server-int-cert.pem >server-cert-bundle.pem

	root_ca client-ca "Test Client Root CA ($dir)" $root
	issue client-int "Test Client Intermediate CA ($dir)" $int client-ca $root $CA_DAYS "$INT_EXT"
	issue client "Test Client ($dir)" $leaf client-int $int $LEAF_DAYS 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName=email:test-client@example.com,URI:spiffe://example.com/test-client\n'
	cat client-cert.pem client-int-cert.pem >client-cert-bundle.pem

	rm -f ./*.srl
	$OPENSSL verify -CAfile server-ca-cert.pem -untrusted server-int-cert.pem server-cert.pem >/dev/null
	$OPENSSL verify -CAfile client-ca-cert.pem -untrusted client-int-cert.pem client-cert.pem >/dev/null

	popd >/dev/null
}

for algo in rsa ecdsa-p384 ed25519 mldsa65; do
	[[ $algo == mldsa* && $HAVE_MLDSA == false ]] && continue
	tls_pki $algo $algo $algo $algo
done
if [[ $HAVE_MLDSA == true ]]; then
	tls_pki mixed rsa ecdsa-p384 mldsa65
fi

# ===
# JWT
# ===

# Sets ALG (JWS alg) and GENKEY (openssl genpkey args) for JWT alg directory $1
jwt_alg() {
	case $1 in
	rs256)
		ALG=RS256
		GENKEY=(-algorithm RSA -pkeyopt rsa_keygen_bits:2048)
		;;
	es384)
		ALG=ES384
		GENKEY=(-algorithm EC -pkeyopt ec_paramgen_curve:P-384)
		;;
	eddsa)
		ALG=EdDSA
		GENKEY=(-algorithm ED25519)
		;;
	ml-dsa-65)
		ALG=ML-DSA-65
		GENKEY=(-algorithm ML-DSA-65 "${MLDSA_SEED_ONLY[@]}")
		;;
	esac
}

# Signs file $2 with key $1, per $ALG; writes the base64url JWS signature to stdout
sign() {
	case $ALG in
	RS256)
		$OPENSSL dgst -sha256 -sign "$1" -binary "$2" | b64url
		;;
	ES384)
		# openssl emits a DER SEQUENCE of r and s; JWS wants them raw, each left-padded to 48 bytes (RFC 7518 3.4)
		$OPENSSL dgst -sha384 -sign "$1" -binary "$2" | $OPENSSL asn1parse -inform DER |
			awk -F: '/INTEGER/ { printf "%096s", $NF }' | tr ' ' 0 | xxd -r -p | b64url
		;;
	EdDSA | ML-DSA-65)
		# Both sign the message directly; ML-DSA's context is empty by default, as RFC 9964 requires
		$OPENSSL pkeyutl -sign -rawin -inkey "$1" -in "$2" | b64url
		;;
	esac
}

# Last $1 bytes of public.pem's DER encoding, ie the raw key for the fixed-size types (EC, OKP, AKP)
raw_pub() { $OPENSSL pkey -pubin -in public.pem -outform DER | tail -c "$1"; }

# Sets JWK_MEMBERS: the RFC 7638 required members of public.pem's JWK, in lexical order, per $ALG
jwk_members() {
	case $ALG in
	RS256)
		local n
		n=$($OPENSSL rsa -pubin -in public.pem -noout -modulus | cut -d= -f2 | xxd -r -p | b64url)
		JWK_MEMBERS=$(printf '"e":"AQAB","kty":"RSA","n":"%s"' "$n") # e is 65537, openssl's default
		;;
	ES384)
		local xy x y
		xy=$(raw_pub 97 | xxd -p -c 256) # 0x04 || x || y, each 48 bytes
		x=$(echo "${xy:2:96}" | xxd -r -p | b64url)
		y=$(echo "${xy:98:96}" | xxd -r -p | b64url)
		JWK_MEMBERS=$(printf '"crv":"P-384","kty":"EC","x":"%s","y":"%s"' "$x" "$y")
		;;
	EdDSA)
		JWK_MEMBERS=$(printf '"crv":"Ed25519","kty":"OKP","x":"%s"' "$(raw_pub 32 | b64url)")
		;;
	ML-DSA-65)
		JWK_MEMBERS=$(printf '"alg":"ML-DSA-65","kty":"AKP","pub":"%s"' "$(raw_pub 1952 | b64url)") # RFC 9964 6
		;;
	esac
}

# $1: key, $2: iat, $3: exp
jwt() {
	local h p
	h=$(printf '{"alg":"%s","typ":"JWT","kid":"%s"}' "$ALG" "$kid" | b64url)
	p=$(printf '{"iss":"https://issuer.example.com","sub":"test-user","aud":"http-log","email":"test-user@example.com","jti":"%s","iat":%d,"nbf":%d,"exp":%d}' \
		"$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')" "$2" "$2" "$3" | b64url)
	printf '%s.%s' "$h" "$p" >signing-input
	printf '%s.%s.%s\n' "$h" "$p" "$(sign "$1" signing-input)"
	rm signing-input
}

now=$(date +%s)
day=86400

for dir in rs256 es384 eddsa ml-dsa-65; do
	[[ $dir == ml-dsa* && $HAVE_MLDSA == false ]] && continue
	jwt_alg $dir
	mkdir out/jwt/$dir
	pushd out/jwt/$dir >/dev/null

	$OPENSSL genpkey "${GENKEY[@]}" -out signing-key.pem 2>/dev/null
	$OPENSSL pkey -in signing-key.pem -pubout -out public.pem
	$OPENSSL genpkey "${GENKEY[@]}" -out other-key.pem 2>/dev/null

	jwk_members
	# RFC 7638 thumbprint: SHA-256 of the required members, in lexical order, no whitespace
	kid=$(printf '{%s}' "$JWK_MEMBERS" | $OPENSSL dgst -sha256 -binary | b64url)
	alg_member=$(printf '"alg":"%s",' "$ALG")
	[[ $ALG == ML-DSA-* ]] && alg_member="" # Already a required member for AKP
	printf '{"keys":[{%s,"use":"sig",%s"kid":"%s"}]}\n' "$JWK_MEMBERS" "$alg_member" "$kid" >public.jwks

	jwt signing-key.pem "$now" $((now + 365 * day)) >valid.jwt
	jwt signing-key.pem $((now - 2 * day)) $((now - day)) >expired.jwt
	jwt other-key.pem "$now" $((now + 365 * day)) >bad-signature.jwt
	rm other-key.pem

	popd >/dev/null
done

# =====
# Local
# =====

pushd out/local >/dev/null

tls_algo ecdsa-p384 # Not ed25519: OpenSSH < 9 can't load PKCS#8 Ed25519 keys, so ssh-keygen couldn't convert it
$OPENSSL req -new "${NEWKEY[@]}" -noenc \
	-subj "/O=http-log test/CN=Test Local" \
	-keyout private.pem -out csr.pem 2>/dev/null
cp private.pem openssh-key.pem
chmod 600 openssh-key.pem # ssh-keygen refuses group/world-readable keys
ssh-keygen -q -p -N '' -f openssh-key.pem >/dev/null # Re-saves in place, in OpenSSH format
cp openssh-key.pem openssh-key-encrypted.pem # Inherits mode 600
ssh-keygen -q -p -P '' -N password -f openssh-key-encrypted.pem >/dev/null
{
	cat private.pem
	$OPENSSL pkey -in private.pem -pubout
} >key.pem
rm private.pem

popd >/dev/null

# ====
# Misc
# ====

if [[ $HAVE_MLDSA == true ]]; then # Also ML-KEM, which comes in the same OpenSSL version
	OPENSSL=$OPENSSL ../pkg/codec/testdata/gen.sh out/misc
fi

echo "Wrote $(pwd)/out"
