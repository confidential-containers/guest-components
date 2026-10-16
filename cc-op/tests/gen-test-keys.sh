#!/bin/sh
# Copyright (c) 2026 IBM Corporation
#
# SPDX-License-Identifier: Apache-2.0
#
# Generate throwaway P-256 test keys for verify_exec_payload.rs.
#
# Usage: gen-test-keys.sh <output-dir>
#
# Writes into <output-dir>:
#   auth.key      user auth private key (PKCS#8 PEM)
#   auth.crt      self-signed certificate for the auth key
#   receiver.key  agent receiver private key (PKCS#8 PEM)
#   attacker.key  private key of a sender that is not the user
#
# Nothing is kept in the repository. The test runs this script into a private temporary
# directory, loads the keys and deletes the directory.

set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: $0 <output-dir>" >&2
    exit 2
fi

out="$1"
umask 077
mkdir -p "$out"

genkey() {
    openssl ecparam -name prime256v1 -genkey -noout |
        openssl pkcs8 -topk8 -nocrypt -out "$1"
}

genkey "$out/auth.key"
genkey "$out/receiver.key"
genkey "$out/attacker.key"

openssl req -new -x509 -key "$out/auth.key" -days 1 \
    -subj "/CN=cc-op test sender" -out "$out/auth.crt"
