#!/usr/bin/env bash
set -euo pipefail

EPHEMERAL=0
OUT_CERT=""
if [[ "${1:-}" == "--ephemeral" ]]; then
  EPHEMERAL=1
  OUT_CERT="${2:?Provide path to write ephemeral public cert PEM}"
fi

KEYDIR=$(mktemp -d)
chmod 700 "$KEYDIR"
CONFIG_FILE="$PWD/work/fdroid/config.yml"

cleanup() {
  rm -f "$CONFIG_FILE"
  rm -rf "$KEYDIR"
}
trap cleanup EXIT

if [[ "$EPHEMERAL" == "1" ]]; then
  PASS=$(python3 -c 'import secrets; print(secrets.token_hex(24), end="")')
  ALIAS="fdroid-ephemeral"
  openssl genrsa -out "$KEYDIR/key.pem" 2048 2>/dev/null
  openssl req -new -x509 -key "$KEYDIR/key.pem" -out "$OUT_CERT" \
    -days 1 -sha256 -subj "/CN=Skyarse Android CI Smoke Test"
  printf '%s' "$PASS" > "$KEYDIR/pass.txt"
  chmod 600 "$KEYDIR/pass.txt"
  openssl pkcs12 -export \
    -in "$OUT_CERT" \
    -inkey "$KEYDIR/key.pem" \
    -out "$KEYDIR/keystore.p12" \
    -name "$ALIAS" \
    -certpbe AES-256-CBC -keypbe AES-256-CBC -macalg sha256 \
    -passout "file:$KEYDIR/pass.txt"
  chmod 600 "$KEYDIR/keystore.p12"
  KEYSTORE_PASS="$PASS"
  KEY_PASS="$PASS"
  EXPECTED_CERT="$OUT_CERT"
else
  : "${FDROID_KEYSTORE_BASE64:?FDROID_KEYSTORE_BASE64 is required}"
  : "${FDROID_KEYSTORE_PASSWORD:?FDROID_KEYSTORE_PASSWORD is required}"
  : "${FDROID_KEY_ALIAS:?FDROID_KEY_ALIAS is required}"
  : "${FDROID_KEY_PASSWORD:?FDROID_KEY_PASSWORD is required}"

  base64 -d <<< "$FDROID_KEYSTORE_BASE64" > "$KEYDIR/keystore.p12"
  chmod 600 "$KEYDIR/keystore.p12"
  ALIAS="$FDROID_KEY_ALIAS"
  KEYSTORE_PASS="$FDROID_KEYSTORE_PASSWORD"
  KEY_PASS="$FDROID_KEY_PASSWORD"
  EXPECTED_CERT="$PWD/repo-signing-cert.pem"
  unset FDROID_KEYSTORE_BASE64 FDROID_KEYSTORE_PASSWORD FDROID_KEY_ALIAS FDROID_KEY_PASSWORD
fi

expected_fpr=$(openssl x509 -in "$EXPECTED_CERT" -noout -fingerprint -sha256 | sed 's/.*=//; s/://g' | tr '[:lower:]' '[:upper:]')
actual_fpr=$(
  KS_PASS="$KEYSTORE_PASS" keytool -list -keystore "$KEYDIR/keystore.p12" \
    -storepass:env KS_PASS -alias "$ALIAS" -rfc |
    openssl x509 -noout -fingerprint -sha256 | sed 's/.*=//; s/://g' | tr '[:lower:]' '[:upper:]'
)
if [[ "$actual_fpr" != "$expected_fpr" ]]; then
  echo "Keystore certificate fingerprint mismatch: expected $expected_fpr, got $actual_fpr" >&2
  exit 1
fi

KS_PATH="$KEYDIR/keystore.p12" KS_ALIAS="$ALIAS" KS_PASS="$KEYSTORE_PASS" KEY_PASS_VAL="$KEY_PASS" \
python3 - <<'PY' "$CONFIG_FILE"
import os, pathlib, yaml

cfg = {
    "repo_url": "https://skyarse.github.io/fdroid-repo/repo",
    "repo_name": "Skyarse Android",
    "repo_icon": "icon.png",
    "repo_description": "Подписанный F-Droid-репозиторий Android-приложений от Skyarse.",
    "archive_older": 0,
    "keystore": os.environ["KS_PATH"],
    "repo_keyalias": os.environ["KS_ALIAS"],
    "keystorepass": os.environ["KS_PASS"],
    "keypass": os.environ["KEY_PASS_VAL"],
}
p = pathlib.Path(__import__("sys").argv[1])
p.write_text(yaml.safe_dump(cfg, sort_keys=False, allow_unicode=True), encoding="utf-8")
os.chmod(p, 0o600)
PY

unset KEYSTORE_PASS KEY_PASS

(
  cd work/fdroid
  fdroid update --verbose
)
