#!/usr/bin/env bash
set -euo pipefail

# PHX Zero-Alloc, Zero-Float & Bare-Metal FASM Audit Gate
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "[1/5] Checking phx-core #![no_std] zero-alloc dependency tree..."
if cargo tree -p phx-core --no-default-features | grep -E '\b(alloc|std)\b'; then
  echo "FAIL: phx-core depends on alloc or std!"
  exit 1
fi

echo "[2/5] Checking phx-core for forbidden process/shell/float usage..."
if grep -rnE 'std::process::Command|sh -c|curl |apt |pacman |brew |sudo |\b(f32|f64)\b' crates/phx-core/src/; then
  echo "FAIL: forbidden shell/process/float construct found in phx-core!"
  exit 1
fi
cargo clippy -p phx-core --no-default-features -- -D clippy::float_arithmetic

echo "[3/5] Assembling FASM bare-metal capsule (Pass-1 == Pass-2 stability + <= 8 KiB)..."
FASM_BIN="${FASM_BIN:-$(command -v fasm || echo "$HOME/.local/bin/fasm")}"
TMP1="$(mktemp /tmp/phx64_p1.XXXXXX.bin)"
TMP2="$(mktemp /tmp/phx64_p2.XXXXXX.bin)"
trap 'rm -f "$TMP1" "$TMP2"' EXIT
"$FASM_BIN" asm/phx64_baremetal_x86_64.fasm "$TMP1"
"$FASM_BIN" asm/phx64_baremetal_x86_64.fasm "$TMP2"
cmp -s "$TMP1" "$TMP2" || { echo "FAIL: FASM Pass-1 != Pass-2!"; exit 1; }
SIZE=$(wc -c < "$TMP1" | tr -d ' ')
echo "      FASM flat binary size: ${SIZE} bytes (limit: 8192 bytes)"
if [ "$SIZE" -gt 8192 ]; then
  echo "FAIL: FASM binary exceeds 8 KiB budget!"
  exit 1
fi

echo "[4/5] Verifying bare-metal aarch64-unknown-none & x86_64-unknown-none compilation..."
RUSTFLAGS="" cargo check -p phx-core --no-default-features --target aarch64-unknown-none --config 'build.rustflags=[]'
RUSTFLAGS="" cargo check -p phx-core --no-default-features --target x86_64-unknown-none --config 'build.rustflags=[]'

echo "[5/5] Running phx-core unit & DDC test suite..."
cargo test -p phx-core --quiet

echo "PASS: PHX zero-alloc + FASM bare-metal audit green (${SIZE}B flat binary, FP_OPS=0)!"
