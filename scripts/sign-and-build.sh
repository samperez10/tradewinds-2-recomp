#!/usr/bin/env bash
# Builds a signed release APK. Uses the keystore from CI secrets when present;
# otherwise generates a throwaway one so tag builds stay installable.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

keystore_password="${KEYSTORE_PASSWORD:-tw2local}"
key_alias="${KEY_ALIAS:-tw2}"
key_password="${KEY_PASSWORD:-$keystore_password}"

if [ -n "${KEYSTORE_BASE64:-}" ]; then
    echo "using keystore from secrets"
    printf '%s' "$KEYSTORE_BASE64" | base64 -d > release.jks
else
    echo "no KEYSTORE_BASE64 secret, generating throwaway keystore"
    rm -f release.jks
    keytool -genkeypair -v \
        -keystore release.jks \
        -alias "$key_alias" \
        -keyalg RSA -keysize 2048 -validity 10000 \
        -storepass "$keystore_password" \
        -keypass "$key_password" \
        -dname "CN=tw2-port, O=local, C=XX" >/dev/null
fi

gradle assembleRelease --no-daemon --stacktrace \
    ${TW2_DATA_ARG:-} \
    ${TW2_GEN_ARG:-} \
    ${TW2_RES_ARG:-} \
    "-Pandroid.injected.signing.store.file=$root/release.jks" \
    "-Pandroid.injected.signing.store.password=$keystore_password" \
    "-Pandroid.injected.signing.key.alias=$key_alias" \
    "-Pandroid.injected.signing.key.password=$key_password"
