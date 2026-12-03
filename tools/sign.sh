#!/bin/sh
# Signing command for "pkg repo <dir> signing_command: tools/sign.sh" (FreeBSD pkg-repo(8) protocol): reads the
# checksum to sign on stdin, prints SIGNATURE / CERT / END. The private key (PEM, RSA) is read from the file
# PKG_SIGNING_KEY_FILE and never written anywhere else; the public key printed is derived from it.
set -eu
KEY="${PKG_SIGNING_KEY_FILE:?PKG_SIGNING_KEY_FILE: path of the private signing key}"
read -r sum
echo SIGNATURE
printf '%s' "$sum" | openssl dgst -sign "$KEY" -sha256 -binary
echo
echo CERT
openssl rsa -in "$KEY" -pubout 2> /dev/null
echo END
