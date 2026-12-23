#!/usr/bin/env bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends \
  librsvg2-bin \
  qrencode \
  openssl \
  python3-venv \
  python3-yaml

venv="${RUNNER_TEMP:-/tmp}/fdroid-venv"
python3 -m venv "$venv"
"$venv/bin/pip" install --quiet --no-cache-dir "fdroidserver==2.4.6"
sudo ln -sf "$venv/bin/fdroid" /usr/local/bin/fdroid

if [[ -n "${ANDROID_HOME:-}" && -d "$ANDROID_HOME/build-tools" ]]; then
  bt=$(find "$ANDROID_HOME/build-tools" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)
  if [[ -n "$bt" ]]; then
    for tool in apksigner aapt aapt2; do
      [[ -x "$bt/$tool" ]] && sudo ln -sf "$bt/$tool" "/usr/local/bin/$tool"
    done
  fi
fi

command -v fdroid keytool jarsigner apksigner rsvg-convert qrencode openssl >/dev/null
fdroid --version
