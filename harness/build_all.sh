#!/usr/bin/env bash
# Copyright 2026 Google LLC
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Build script for the openSFI firmware reference stack.
# For selective builds, verification, and interactive boots, use ./opensfi.
set -euo pipefail

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  cat <<'EOF'
Usage: harness/build_all.sh [--with-linux]

Builds the openSFI reference stack:
  1. UPCI v0.2 reference wire blobs and documentation
  2. libopensfi freestanding core and VAL libraries (x86_64 + aarch64)
  3. QEMU ARM64 sbsa-ref firmware (TF-A BL2 + EDK2 SbsaQemu)
  4. QEMU x86_64 Q35 firmware (EDK2 OvmfPkgX64)
  5. QEMU x86_64 Q35 firmware (coreboot emulation/qemu-q35)

Options:
  --with-linux   Also build Buildroot Linux verification images (x86_64 + aarch64)
  -h, --help     Show this help message and exit

Environment:
  JOBS           Parallel make/build jobs (default: nproc)

For selective component builds and verification, run: ./opensfi -h
EOF
  exit 0
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec "${ROOT}/opensfi" build firmware "$@"
