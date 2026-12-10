# openSFI & UPCI Reference Implementation

Vendor-neutral reference implementation of the OCP Open Platform Firmware **openSFI (FAS v0.5)** interface and **UPCI (v0.2)** declarative platform configuration pipeline, verified from firmware entry through Linux 6.12 userspace across four QEMU targets (EDK2 ARM64, U-Boot ARM64, EDK2 x86_64, coreboot x86_64) and Arm's public Neoverse-V3 Reference Design FVP (`FVP_RD_V3`, Cortex-M7 SCP + TF-A RME + EDK2 `SgiPkg`).

> **Note:** Signing keys under `upcic/keys/` are ephemeral test fixtures for virtual target verification only. Never use them in production.

## Quick Start

Host prerequisites: Python 3.10+, `git`, `cmake`, `make`, `gcc`, `g++`, `openssl`, `aarch64-linux-gnu-gcc`, `nasm`, `iasl`, `uuid-dev`, `dosfstools` (`mkfs.vfat`), `mtools` (`mcopy`), `qemu-system-x86_64`, `qemu-system-aarch64`, `swtpm` (for TPM2 rollback verification), optional `arm-none-eabi-gcc` (for the Cortex-M7 target), and Docker (for `coreboot/coreboot-sdk:latest`).

```bash
python3 -m venv upcic/.venv
upcic/.venv/bin/pip install -e ./upcic -e ./examples/external-plugin/upcic_silicon_example pytest
./opensfi bootstrap --apply-patches                     # Clone pinned upstream trees, apply patches, link integrations
```

## CLI Usage

Use `./opensfi` at the repository root:

```bash
./opensfi -h                                            # Top-level help
./opensfi list                                          # Targets, scenarios, guest images, policies
./opensfi bootstrap --apply-patches                     # Fetch pinned upstream trees, patches, and symlinks
./opensfi bootstrap --check                             # Verify pinned upstream trees & patches
./opensfi build firmware                                # Policies, libopensfi, SBSA, U-Boot, OVMF, coreboot
./opensfi build linux                                   # Buildroot Linux 6.12 guests (x86_64 + aarch64)
./opensfi verify                                        # Unit, plugin SDK, CTS, 4-target firmware + Linux OS audit
./opensfi verify uboot-sbsa -s dynamic -v               # U-Boot ARM64 signed Ed25519 dynamic policy check
./opensfi verify coreboot -s dynamic -v                 # coreboot x86_64 signed dynamic policy + Type 9 + CEDT check
./opensfi boot -t ovmf -s dynamic --interactive         # Interactive Linux console (exit: Ctrl-A X)
./opensfi boot -t uboot-sbsa -s dynamic --interactive   # U-Boot ARM64 -> Linux interactive console
./opensfi policy inspect build/policies/qemu-q35-alt-policy.upci.sbin
./opensfi policy sign build/policies/qemu-q35-alt-policy.upci.bin -k upcic/keys/opensfi_demo_ed25519.pem
./opensfi policy diff upcic/boards/qemu_q35_baseline.yaml upcic/boards/qemu_q35_alt_policy.yaml
./opensfi footprint                                     # ELF/PE section footprints and measured boot metrics
```

## Architecture

- **`spec/`** — Normative alignment notes ([FAS_v05_ALIGNMENT.md](spec/FAS_v05_ALIGNMENT.md)), platform scoping guide ([PLATFORM_SCOPING.md](spec/PLATFORM_SCOPING.md)), and the OCP WG v0.6 RFC package ([OCP_UPSTREAM_RFC_v06.md](spec/OCP_UPSTREAM_RFC_v06.md)).
- **`libopensfi/`** — Freestanding C89 (`-ffreestanding -nostdlib`) core library:
  - FAS v0.5 APIs (`InitializeSilicon`, `ExecutePostSiliconInitOp`, `HostFWMain`) and Stage Sequence Manifests
  - Normative Firmware Handoff v2 (`0x4A0FB10B`) Transfer List with 8-bit checksum and `0x1000–0x1FFF` openSFI tag registry
  - Graduated Input Envelope (`SFI_INPUT_ENVELOPE`) supporting Tier 0 (opaque vendor payloads), Tier 1 (hybrid UPCI + `vendor_extensions`), and Tier 2 (canonical UPCI wire)
  - Authenticated UPCI Signed Envelope (`UPCI_SIGNED_HEADER`, `'UCPS'`) with freestanding RFC 8032 Ed25519 verification (`SfiCrypto.c`), anti-rollback floor enforcement, and pluggable host/RoT verifier callback (`UPCI_CRYPTO_VERIFY_FN`)
  - Ready-to-install SMBIOS Type 17 (`0x1004`) / ACPI `MCFG` & `CEDT` (`0x0004`) emitters alongside semantic `0x1007`/`0x100B`/`0x100C` -> SMBIOS Type 9 and dynamic ACPI 6.4 `SRAT`, `SFIPCIE `, and `SFIPERIP` AML SSDT builders (`iasl -d` validated)
  - Reference freestanding VALs (`qemu_q35` for x86_64, `qemu_sbsa` for ARM64, plus `cortex_m7_mc` co-processor example)
  - 16-test FAS v0.5 Conformance Test Suite (`cts_v05`) and deterministic host unit tests
- **`upcic/`** — Vendor-neutral UPCI v0.2 YAML compiler emitting canonical TLV wire blobs (`UPCI_BLOB`), Ed25519 signed envelopes (`.upci.sbin`), static C fallback policy tables, and traceability docs. External silicon/platform plugins load via Python `upcic.plugins` entry points.
- **`host-fw/`** — Thin host firmware integrations compiling `libopensfi` directly with zero source duplication:
  - `host-fw/edk2/OpenSfiPkg/` — Unified, vendor-neutral EDK2 package sharing `libopensfi` via symlink (`Core/`), providing `OpenSfiPei` + `OpenSfiDxe` (ARM64 `SbsaQemu` and x86_64 `OvmfPkgX64`, including ready SMBIOS Type 17 / ACPI `CEDT` / TPM2 rollback store) and the standalone DXE orchestrator `OpenSfiValDxe` (used by Arm `FVP_RD_V3`, with optional `gOpenSfiValProtocolGuid` bridge and configurable dynamic `SFIPCIE `/`SFIPERIP` ACPI scope styles `0–4`)
  - `host-fw/arm-rdv3/` — Arm Neoverse RD-V3 FVP (`RD-INFRA-2024.12.20`) full pre-AP integration: Cortex-M7 `SCP-firmware` (`libopensfi` +14 KiB) -> TF-A BL2 RME Root-to-NS Transfer List relay -> shared `host-fw/edk2/OpenSfiPkg` (`OpenSfiValDxe`) + `OpenSfiRdV3ValDxeLib` -> Linux 6.12 (see [host-fw/arm-rdv3/README.md](host-fw/arm-rdv3/README.md))
  - `host-fw/u-boot/` — U-Boot (`qemu-arm-sbsa`) integration consuming TF-A BL2's Transfer List with 0 legacy SiP SMCs, installing ready SMBIOS Type 17 + synthesized Type 9 + ACPI `CEDT`, and booting Linux via `bootefi`
  - `host-fw/coreboot/` — `emulation/qemu-q35` integration compiling the same `QemuQ35Val`, persisting the Transfer List in CBMEM, installing ready SMBIOS Type 17 + synthesized Type 9 + ACPI `CEDT`, and booting Linux via `CONFIG_PAYLOAD_LINUX=y`
  - `host-fw/tfa/` — TF-A `qemu_sbsa` BL2 integration reading optional signed `.upci.sbin` staged in `flash1` (`0x1FF00000`) and staging `0x1000+` openSFI Transfer Entries into TF-A's native `TRANSFER_LIST=1` buffer
- **`examples/external-plugin/`** — Zero-fork out-of-tree `upcic.plugins` compiler backend and standalone southbound VAL CMake SDK passing all 16 FAS v0.5 conformance tests.
- **`os-verify/buildroot-external/`** — Reproducible Buildroot `BR2_EXTERNAL` tree producing minimal Linux 6.12.27 + BusyBox + `dmidecode` + `pciutils` images for `x86_64` and `aarch64` with automated OS-level SMBIOS Type 17/Type 9, ACPI `MCFG`/`CEDT`, and PCIe `SltCtl` verification (`opensfi-os-audit`).
- **`harness/`** — Unified `./opensfi` CLI runner (`opensfi_cli.py`), verification suite, interactive boot helper, and binutils section footprint analyzer (`footprint.py`).

## License

Licensed under **BSD-2-Clause-Patent** (see [LICENSE](LICENSE)) for full compatibility with EDK2 (`BSD-2-Clause-Patent`), Trusted Firmware-A / SCP-firmware (`BSD-3-Clause`), and GPLv2 firmware codebases (`coreboot`, `U-Boot`). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for algorithm attributions and upstream references, and [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines.

## Security & Disclaimer

This is not an officially supported Google product. Eligibility for the [Google Open Source Software Vulnerability Rewards Program](https://bughunters.google.com/open-source-security) is determined by the [Google Open Source Software Vulnerability Reward Program Rules](https://bughunters.google.com/about/rules/open-source/google-open-source-software-vulnerability-reward-program-rules).
