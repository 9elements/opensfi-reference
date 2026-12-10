# Third-Party Notices & Provenance

This repository contains source code only; no pre-built third-party binaries are
distributed.

## 1. Public-Domain Cryptographic Algorithm Reference

- **Component:** `libopensfi/src/common/SfiCrypto.c` (and the identical copy
  staged in `host-fw/arm-rdv3/patches/scp_firmware_opensfi.patch`)
- **Attribution:** Curve25519 / Ed25519 GF(2^255 - 19) 16-limb field arithmetic
  is adapted from **TweetNaCl** (Daniel J. Bernstein, Bernard van Gastel,
  Wesley Janssen, Tanja Lange, Peter Schwabe, Sjaak Smetsers, 2013 —
  <https://tweetnacl.cr.yp.to/>).
- **License:** Public Domain (as published by the TweetNaCl authors).
- **Scope:** Signature verification and SHA-512 hashing only (authentication and
  data integrity; no confidentiality encryption).

## 2. Upstream Firmware & Guest OS Repositories (Not Vendored)

The build harness (`harness/upstream_manifest.yaml`) and Arm FVP integration
(`host-fw/arm-rdv3/`) fetch and patch the following public upstream projects at
build time under their respective open-source licenses:

- **TianoCore EDK2** (`edk2`, `edk2-platforms`, `edk2-non-osi`) — `BSD-2-Clause-Patent`
- **Trusted Firmware-A** (`tf-a`) — `BSD-3-Clause`
- **Arm SCP-firmware** (`scp-firmware`, `RD-INFRA-2024.12.20`) — `BSD-3-Clause`
- **coreboot** (`coreboot`) — `GPL-2.0-only`
- **Das U-Boot** (`u-boot`) — `GPL-2.0-or-later`
- **Buildroot** (`buildroot`) — `GPL-2.0-or-later`
