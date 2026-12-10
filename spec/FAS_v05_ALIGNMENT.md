# openSFI FAS v0.5 Normative Alignment & Proposed v0.6 Extensions

This document strictly separates what is **normative in openSFI FAS v0.5** (and Arm Firmware Handoff v2) from **proposed v0.6 integrator extensions** demonstrated by this reference implementation.

---

## 1. Normative FAS v0.5 Baseline (Implemented Literally)

### 1.1. Core Entry Points (FAS v0.5 Chapter 8)
- `SFIStatus InitializeSilicon(void *SFIInput, void *SFIOutput, uint32_t InitStageID);`
- `SFIStatus ExecutePostSiliconInitOp(void *SFIInput, void *SFIOutput, uint32_t PostInitOpsID);`
- `void HostFWMain(void *SFIMemData);` (defined by openSFI, implemented by host firmware)

### 1.2. Hardware-Derived SoC Enforcement (FAS v0.5 Chapter 7)
- VAL derives executing SoC identity strictly from hardware registers/instructions (`CPUID` + MCH PCI VID/DID on x86; `MIDR_EL1` on ARM64). Host input never asserts or overrides SoC identity.
- Unsupported silicon returns `SFI_STATUS_UNSUPPORTED_SOC` up-front with zero externally visible hardware side effects.
- Enforcement is invariant across the boot session and applies uniformly to **both** `InitializeSilicon()` and `ExecutePostSiliconInitOp()`.
- Test hooks for host-side unit/CTS execution are strictly compile-time gated under `#ifdef OPENSFI_HOST_TEST` and never compiled into firmware binaries.

### 1.3. Lifecycle Phases, Stage IDs & Manifest (FAS v0.5 Chapters 9–10)
- Three normalized phases: **PEP** (Pre-Host FW Execution) -> **OSIP** (`MIP`, `ARP`, `PPI`, `OSL`) -> **PSP** (Post Silicon-Init).
- Stage IDs are identifiers, not an implicit numeric sequence; execution order is driven by a read-only `const INIT_STAGES` Stage Sequence Manifest (`SFI_STAGE_MANIFEST`):
  - `SFI_INIT_STAGE_LIB_INIT` (Optional sizing/metadata query)
  - `SFI_STAGE_MEM_INIT` (`OSIP.MIP`)
  - `SFI_STAGE_SI_RECONFIG` (`OSIP.ARP` — supports iterative convergence)
  - `SFI_STAGE_RESET_REQUEST` (`OSIP.ARP` — conditional platform reset)
  - `SFI_STAGE_POST_PCI_INIT` (`OSIP.PPI`)
  - `SFI_STAGE_PREPARE_FOR_OS_HANDOFF` (`OSIP.OSL`)
  - `SFI_STAGE_EXIT_HOST_FW` (`OSIP.OSL`)
- Unsupported stages in a manifest return `SFI_STATUS_UNSUPPORTED_STAGE` and are skipped cleanly by host firmware.

### 1.4. Firmware Handoff v2 Transfer List (FAS v0.5 Section 8.6)
- Binary wire layout conforms byte-for-byte to Firmware Handoff v2 (`Signature = 0x4A0FB10B`, 24-byte header with 8-bit modulo-256 byte-sum checksum when `TRANSFER_LIST_FL_HAS_CHECKSUM` is set, 8-byte entry headers: 24-bit `tag_id`, 8-bit `hdr_size`, 32-bit `data_size`, 8-byte aligned entries).
- Standard Firmware Handoff tags (`0x0000–0x0FFF`) are preserved unmodified (`0x0001` FDT, `0x0004` ACPI Table Aggregate, `0x0005` TPM Event Log, `0x0006` TPM CRB).
- openSFI-defined Transfer Entries strictly occupy `0x1000–0x1FFF`:
  - `0x1001` `XFERLIST_TAG_BOOT_MODE` (FAS v0.5 Section 8.6.2)
  - `0x1002` `XFERLIST_TAG_LOG` (FAS v0.5 Section 8.6.3)
- SoC-family / vendor-specific Transfer Entries strictly occupy `0x2000–0x2FFF`.

---

## 2. Proposed v0.6 Extensions (Clearly Scoped Integrator Proposals)

These constructs address open TBDs and active debates in FAS v0.5:

### 2.1. Normative Common Envelope & Graduated Convergence (`OpenSfiEnvelope.h`)
Resolves FAS v0.5 Chapter 11 / Appendix B tension between raw vendor C headers (which break host firmware vendor independence) and runtime JSON/CBOR (unviable in CAR/SRAM):
- `SFI_INPUT_ENVELOPE` provides a universal, fixed outer header (`StructVersion`, `TotalSize`, `OutputCapacity`, `Flags`, `VendorID`, `PayloadFormat`, `TempRamBase`, `TempRamSize`, `TransferListAddr`, `TransferListSize`, `PayloadOffset`, `PayloadSize`).
- Graduated convergence via `PayloadFormat`:
  - **Tier 0 (`SFI_PAYLOAD_FORMAT_VENDOR_OPAQUE`):** Bounded opaque vendor payload (e.g., raw silicon-vendor parameter blocks or co-processor blobs) with zero vendor headers in generic host firmware.
  - **Tier 1 (`SFI_PAYLOAD_FORMAT_UPCI_HYBRID`):** Canonical UPCI TLV wire blob plus namespaced vendor extension TLVs (`0x2000–0x2FFF`).
  - **Tier 2 (`SFI_PAYLOAD_FORMAT_UPCI_WIRE`):** Fully standardized UPCI TLV wire blob (`UPCI_WIRE_MAGIC`).

### 2.2. Dual Execution Profiles (Host-Orchestrated vs. Co-Processor / Pre-AP)
Accommodates hyperscale Arm SoCs and disaggregated x86 architectures where an SCP, Management Core, or RoT completes DRAM/SerDes init before the Application Processor (AP) exits reset:
- **Host-Orchestrated Profile:** Host firmware drives `OSIP.MIP -> ARP -> PPI -> OSL` synchronously via `InitializeSilicon()`.
- **Co-Processor / Pre-AP Profile:** Early co-processor ingests the identical UPCI wire blob (over MCTP/PLDM/I3C or SRAM), executes silicon init before AP release, and populates the Firmware Handoff v2 Transfer List in `PEP`. The AP's Stage Sequence Manifest marks pre-completed stages as skipped, and host firmware consumes the exact same Transfer Entries identically.

### 2.3. Ready-to-Install Records/Tables vs. Typed Fragments (Tag Registry `0x1003–0x100C`)
Resolves the WG debate on whether silicon emits finished SMBIOS/ACPI tables or raw fragments, while preserving host-firmware neutrality (VAL never invokes `EFI_SMBIOS_PROTOCOL` or `EFI_ACPI_TABLE_PROTOCOL`):
- **Ready-to-Install Records/Tables** (when a single stage owns 100% of the data):
  - `0x0004` `TRANSFER_ENTRY_TAG_ID_ACPI_TABLE_AGGREGATE` (Standard FH v2 tag for self-contained ACPI tables such as `MCFG`, CXL `CEDT`, `SSDT`, `BDAT`; host firmware verifies checksum and installs directly via `EFI_ACPI_TABLE_PROTOCOL`, coreboot `acpi_add_table()`, or U-Boot `ACPI_WRITER`)
  - `0x1004` `XFERLIST_TAG_SMBIOS_RECORD` (Pre-formatted DMTF SMBIOS record + string set, e.g., Type 16/17; host firmware installs directly into live SMBIOS table)
- **Typed Hardware Fragments** (required for early memory bootstrapping or cross-stage/board merging):
  - `0x1003` `XFERLIST_TAG_RESOURCE_DESCRIPTOR` (Usable DRAM, CAR/SRAM, MMIO, Reserved, CXL Memory)
  - `0x1005` `XFERLIST_TAG_CPU_TOPOLOGY` (ISA-neutral CPU/socket/cluster/NUMA descriptor)
  - `0x1006` `XFERLIST_TAG_INTERRUPT_CTRL` (GICv3 on ARM64 / LAPIC+IOAPIC on x86)
  - `0x1007` `XFERLIST_TAG_PCIE_TOPOLOGY` (ECAM, MMIO32/64, active root ports + negotiated/capped slot capabilities — consumed by EDK2, coreboot, and U-Boot to synthesize SMBIOS Type 9 and dynamic `SFIPCIE ` AML SSDTs)
  - `0x1008` `XFERLIST_TAG_NUMA_AFFINITY` (Memory/CPU/CXL affinity spans for composite ACPI `SRAT` synthesis)
  - `0x1009` `XFERLIST_TAG_UPCI_PROVENANCE` (Active policy source, CRC32, `XFERLIST_UPCI_FLAG_AUTHENTICATED`, `TIER1_HYBRID`, dynamic vs. fallback state)
  - `0x100A` `XFERLIST_TAG_STAGE_TELEMETRY` (Per-stage execution status, duration, and output flags)
  - `0x100B` `XFERLIST_TAG_BOARD_PERIPHERAL` (Tier 0 portable UART/I2C/GPIO/SPI board peripherals -> dynamic `SFIPERIP` AML SSDT with `_HID`/`_CRS`/`_DSD`)
  - `0x100C` `XFERLIST_TAG_GPIO_MAP` (Tier 0 board GPIO pin-to-net map -> `Device(\_SB.GP00)` in `SFIPERIP` SSDT)

### 2.4. Authenticated UPCI Signed Policy Envelope (`OpenSfiUpciWire.h`, `OpenSfiCrypto.h`)
Addresses trust boundaries when UPCI policy is delivered out-of-band (BMC/PLDM, external SPI region, or QEMU `fw_cfg`/flash staging):
- `UPCI_SIGNED_HEADER` (`Magic = 'UCPS'`, 88 bytes) wraps an unmodified canonical `UPCI_WIRE_HEADER` (`'UPCI'`) payload with `SignatureAlgo`, `KeyId`, `RollbackVersion`, `PayloadLength`, and a 64-byte signature.
- `UpciWireUnwrapAndValidate()` enforces a caller-provided `UPCI_VERIFY_POLICY` supporting three trust paths without coupling `libopensfi` to any single firmware crypto stack:
  1. Built-in freestanding RFC 8032 Ed25519 verification (`SfiCrypto.c`, zero-libc, zero-heap) against an immutable public key provisioned in flash/ROM/fuses.
  2. Pluggable host crypto callback (`UPCI_CRYPTO_VERIFY_FN`) delegating to EDK2 `CryptoPkg`, TF-A `mbedTLS`, or coreboot `vboot`.
  3. RoT pre-verified pass-through (`PreVerifiedByRot = 1`) when a Silicon Root of Trust (e.g., Caliptra or BMC RoT) verifies the policy before releasing the AP or staging DRAM.
- Anti-rollback floor (`MinRollbackVersion`) and fail-closed fallback (`RequireSignature`) transition cleanly to `XFERLIST_UPCI_SOURCE_DEGRADED_FALLBACK` on signature, key-ID, or rollback rejection.
