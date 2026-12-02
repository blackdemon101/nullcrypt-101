#!/usr/bin/env bash
set -euo pipefail

echo "[NULLCRYPT 101] Building executable for $(uname -s)..."
ICON_ARG="--icon=assets/icon.png"
EXTRA_ARGS=""
if [ "$(uname -s)" = "Darwin" ]; then
  ICON_ARG="--icon=assets/icon.icns"
  EXTRA_ARGS="--windowed"
fi

pyinstaller \
  --noconfirm \
  --onefile \
  --noconsole \
  "$ICON_ARG" \
  $EXTRA_ARGS \
  --name=NullCrypt101 \
  --add-data="assets:assets" \
  --add-data="data:data" \
  --collect-data=customtkinter \
  --collect-submodules=Crypto \
  --collect-submodules=cryptography \
  --hidden-import=customtkinter \
  --hidden-import=cryptography \
  --hidden-import=argon2 \
  --hidden-import=bcrypt \
  --hidden-import=blake3 \
  --hidden-import=xxhash \
  --hidden-import=brotli \
  --hidden-import=qrcode \
  --hidden-import=PIL \
  --hidden-import=defusedxml \
  --hidden-import=mutagen \
  --clean \
  main.py

echo "[NULLCRYPT 101] Build complete in dist/"
