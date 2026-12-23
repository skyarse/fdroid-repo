#!/usr/bin/env bash
set -euo pipefail
sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends \
  fdroidserver \
  default-jdk-headless \
  apksigner \
  aapt \
  aapt2 \
  librsvg2-bin \
  qrencode \
  openssl \
  python3-yaml
