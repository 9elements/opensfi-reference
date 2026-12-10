# OCP openSFI v0.6 Upstream RFC & Reference Contribution Package

This RFC packages concrete, implementation-proven specification proposals and reference code from this reference implementation to resolve open TBDs and architectural gaps identified in **openSFI FAS v0.5**. Every proposal below is backed by freestanding C89 code (`-ffreestanding -nostdlib`, 0 libc imports), a 16-test executable Conformance Test Suite (`cts_v05`), 4-firmware QEMU Linux 6.12 CI (`EDK2 x86_64`, `coreboot x86_64`, `TF-A + EDK2 ARM64`, `TF-A + U-Boot ARM64`), and Arm Neoverse RD-V3 FVP validation (Cortex-M7 SCP + TF-A RME + EDK2 + Linux 6.12).

---

## 1. Summary of Spec Gaps Addressed

| FAS v0.5 Section / TBD | Observed Failure Mode | Proposed v0.6 Resolution | Reference Code / Tests |
| :--- | :--- | :--- | :--- |
| **Ch. 8.1 & App. B** (No output buffer size on `void *SFIOutput`) | Buffer overflow risk in pre-DRAM CAR/SRAM; host cannot validate bounds without vendor headers | Normative fixed `SFI_INPUT_ENVELOPE` / `SFI_OUTPUT_ENVELOPE` carrying `StructVersion`, `TotalSize`, `OutputCapacity`, and `TransferListAddr`/`Size`; undersized outputs return `SFI_STATUS_BUFFER_TOO_SMALL` | `libopensfi/include/opensfi/OpenSfiEnvelope.h`, `cts_v05` |
| **Ch. 11** (Vendor-defined stage-specific C input headers) | Re-introduces silicon vendor header lock-in inside generic host firmware | Graduated convergence via `PayloadFormat`: Tier 0 (`VENDOR_OPAQUE`), Tier 1 (`UPCI_HYBRID` with `0x2000+` opaque vendor TLVs), Tier 2 (`UPCI_WIRE`); zero vendor `#include`s in generic host FW | `OpenSfiEnvelope.h`, `OpenSfiUpciWire.h`, `host-fw/edk2/OpenSfiPkg` |
| **Ch. 9** (Host-orchestrated-only boot model) | Excludes ARM64 and disaggregated server SoCs where an SCP/MC executes DRAM & SerDes init before AP release | Dual Execution Profiles (`SFI_EXEC_PROFILE_HOST_ORCHESTRATED` vs. `SFI_EXEC_PROFILE_COPROCESSOR_PRE_AP`) with `SFI_STAGE_FLAG_PRE_COMPLETED` in `SFI_STAGE_MANIFEST` | `OpenSfiStages.h`, `host-fw/tfa`, `libopensfi/vals/cortex_m7_mc` |
| **Sec. 8.6 & App. G** (Incomplete Transfer List tag registry) | Only `0x1001` (`BOOT_MODE`) and `0x1002` (`LOG`) are specified; `XFERLIST_SMBIOS_RECORD` is TBD | Standardize `0x1003–0x100C` (resources, ready SMBIOS, CPU topology, interrupt controller, PCIe/CXL, NUMA affinity, UPCI provenance, stage telemetry, board peripherals, GPIO map) strictly within `TagIDHigh == 0` for byte-exact `ArmTransferListLib` interop | `OpenSfiTransferList.h`, `TransferList.c` |
| **Ch. 11 & Security** (Unsigned external board config / flash regions) | Dynamic board policy staged in flash regions or BMC transport lacks authenticity & rollback enforcement | Optional `UPCI_SIGNED_HEADER` (`'UCPS'`, 88 bytes) supporting freestanding Ed25519, host crypto callback, or RoT pre-verified pass-through, plus monotonic anti-rollback floor and fail-closed `DEGRADED_FALLBACK` | `OpenSfiCrypto.h`, `SfiCrypto.c`, `UpciWire.c` |
| **App. E** (Dwindling Southbound VAL lifecycle) | Integrators lack concrete blueprint for migrating existing x86 and ARM64 platforms without waiting for closed vendor ROMs | Two-layer adapter pattern: build-time `upcic.plugins` for closed pre-DRAM formats + runtime Southbound VAL wrapping post-DRAM silicon init stages + dynamic SMBIOS/ACPI table builders | `OpenSfiSmbiosAcpi.c`, `examples/external-plugin`, `spec/PLATFORM_SCOPING.md` |

---

## 2. Normative Transfer List Tag Registry Proposal (`0x1000–0x2FFF`)

All openSFI tags preserve Firmware Handoff v2 (`Signature = 0x4A0FB10B`, 24-byte header, 8-bit modulo-256 checksum, 8-byte aligned entries) and never collide with standard tags (`0x0000–0x0FFF` including `0x0004` ACPI Table Aggregate, `0x0005` TPM Event Log, `0x0006` TPM CRB):

| Tag ID | Name | Payload Type | Producer -> Consumer Contract |
| :--- | :--- | :--- | :--- |
| `0x1001` | `XFERLIST_TAG_BOOT_MODE` | Fixed (4 B) | Normative FAS v0.5 Sec 8.6.2 (UEFI PI boot mode) |
| `0x1002` | `XFERLIST_TAG_LOG` | Variable | Normative FAS v0.5 Sec 8.6.3 (chunked UTF-8 silicon log) |
| `0x1003` | `XFERLIST_TAG_RESOURCE_DESCRIPTOR` | Fixed (24 B) | Native DRAM, MMIO, Reserved, Temporary RAM, and distinct CXL Type 3 pools |
| `0x1004` | `XFERLIST_TAG_SMBIOS_RECORD` | Variable | Ready-to-install DMTF SMBIOS record + string set (e.g., Type 16/17) |
| `0x1005` | `XFERLIST_TAG_CPU_TOPOLOGY` | Variable | Streamed ISA-neutral CPU topology (`XferListReserveEntry`, scales to 512–1024+ threads with 0 stack arrays) |
| `0x1006` | `XFERLIST_TAG_INTERRUPT_CTRL` | Fixed (40 B) | GICv3 (`GICD`/`GICR`/`GITS`) on ARM64 or LAPIC/IOAPIC on x86_64 |
| `0x1007` | `XFERLIST_TAG_PCIE_TOPOLOGY` | Variable | ECAM/MMIO windows + root ports (max/current speed/width, CXL DVSEC, hotplug, slot designation) |
| `0x1008` | `XFERLIST_TAG_NUMA_AFFINITY` | Fixed (32 B) | Memory/CPU/CXL proximity domains for composite ACPI `SRAT` synthesis |
| `0x1009` | `XFERLIST_TAG_UPCI_PROVENANCE` | Fixed (56 B) | Active policy source (`STATIC_FALLBACK`/`DYNAMIC_WIRE`/`DEGRADED_FALLBACK`), CRC32, auth/key/rollback/tier flags, board name |
| `0x100A` | `XFERLIST_TAG_STAGE_TELEMETRY` | Fixed (32 B) | Per-stage `StageID`, `Status`, `DurationUs`, `OutputFlags`, `TransferListUsedBytes` |
| `0x100B` | `XFERLIST_TAG_BOARD_PERIPHERAL` | Fixed (96 B) | Tier 0 portable board peripherals (UART, I2C controller/device, GPIO/SPI controller: `_HID`, `_UID`, MMIO/IRQ, bus/addr, clock, compatible) |
| `0x100C` | `XFERLIST_TAG_GPIO_MAP` | Fixed (32 B) | Tier 0 board GPIO pin-to-net wiring (`PinNumber`, direction, active level, interrupt trigger, net name) |
| `0x2000–0x2FFF` | `XFERLIST_TAG_VENDOR_*` | Variable | Tier 1 opaque SoC-family vendor extensions (`UPCI_WIRE_VENDOR_EXT_HEADER` + opaque payload) |

---

## 3. Tier 0 Structural vs. Tier 1 Vendor-Extension Governance Rule

To prevent UPCI from turning into a bloated re-encoding of silicon-specific registers, this RFC proposes a strict schema boundary:

- **Tier 0 (`0x0001–0x0FFF`, Portable Structural Topology):** Only host-visible, cross-vendor platform contracts belong in canonical UPCI tags — PCIe/CXL lane topology and slot metadata, memory/NUMA policy, board peripheral wiring (UART/I2C/GPIO/SPI buses, addresses, IRQs, ACPI `_HID`/compatible), and board metadata.
- **Tier 1 (`0x2000–0x2FFF`, Opaque Vendor Extensions):** Silicon-physics tuning and stepping errata (SerDes Tx/Rx EQ taps, voltage/power margins, silicon PHY workarounds) remain opaque namespaced payloads inside the exact same signed UPCI blob, forwarded verbatim to the VAL and Vendor Transfer List namespace (`0x2000–0x2FFF`) with `XFERLIST_UPCI_FLAG_TIER1_HYBRID` recorded in `0x1009`.

### Dynamic ACPI Synthesis Rules
Host firmware consumes Transfer List fragments using freestanding builders (`OpenSfiSmbiosAcpi.c`, zero libc/heap, verified via `iasl -d` and Linux ACPICA):
1. **`SRAT` (`OpenSfiBuildAcpiSratFromTl`):** Synthesizes LAPIC/x2APIC (x86_64) or GICC (ARM64) plus DDR5 and hot-pluggable CXL memory affinity directly from `0x1005` + `0x1008`.
2. **`SFIPCIE ` SSDT (`OpenSfiBuildAcpiPcieSlotsSsdt`):** Supports **Mode 0 (`DEFINE_DEVICES`)** for platforms with empty `\_SB.PCI0` DSDTs and **Mode 1 (`EXTEND_EXISTING`)** for platforms whose vendor DSDT already declares root port scopes (`Scope(\_SB.PC0x.RPxx)` / `BRPx`), attaching `_DSD` Device Properties plus `Device (\_SB.OSFI)` (`_HID="PRP0001"`).
3. **`SFIPERIP` SSDT (`OpenSfiBuildAcpiBoardPeripheralsSsdt`):** Emits `Device (BP00..BPnn)` with `_HID`, `_UID`, `_STA`, optional `_CRS` (`Memory32Fixed` + `Interrupt`), and `_DSD` from `0x100B`, `Device (GP00)` from `0x100C`, and `Device (VEXT)` provenance from `0x2000–0x2FFF`.

---

## 4. Adoption Blueprint: Dwindling Southbound VAL (SSImG / SSInG Template)

Aligning with FAS v0.5 Appendices D and E, integrators deploy openSFI today without waiting on closed pre-DRAM ROM changes:

1. **Baked-In Flash Blob Baseline (Zero BMC Dependency):** Reserve a small (e.g., 4 KiB) data partition in flash/FV/FIP for the signed UPCI blob. Compile and qualify **one** firmware binary per SoC family; swap only the UPCI data partition across board SKUs or risers. Optional out-of-band BMC delivery (PLDM/IPMI) overrides the same parser without adding a second code path.
2. **Hard Host-FW Boundary:** Generic host firmware (`OpenSfiPkg` DXE, coreboot `ramstage`, U-Boot) links strictly against `<opensfi/OpenSfi.h>` with **zero** silicon vendor `#include`s or package dependencies.
3. **Southbound VAL Shim Mapping (Generic x86 & ARM64 Template):**
   - `SFI_INIT_STAGE_LIB_INIT` -> Bind silicon working memory, verify hardware SoC identity (`CPUID` / `MIDR_EL1`), and install legacy compatibility services if needed.
   - `SFI_STAGE_MEM_INIT` (`OSIP.MIP`) -> Execute DRAM init on host-orchestrated platforms, or return `SFI_STATUS_UNSUPPORTED_STAGE` (`PRE_COMPLETED`) when pre-AP firmware trained DRAM in `PEP`.
   - `SFI_STAGE_SI_RECONFIG` (`OSIP.ARP`) -> Execute PCIe/CXL/IO silicon init driven by verified UPCI policy; return `SFI_STATUS_RESET_REQUIRED` if platform reset convergence is needed.
   - `SFI_STAGE_POST_PCI_INIT` (`OSIP.PPI`) -> Execute post-enumeration silicon init after host BAR/bus allocation.
   - `SFI_STAGE_PREPARE_FOR_OS_HANDOFF` / `SFI_STAGE_EXIT_HOST_FW` (`OSIP.OSL`) -> Execute pre-OS silicon handoff and hardware lockdowns, recording per-stage `0x100A` telemetry in the Transfer List.
4. **Executable Verification Gate:** Any VAL claiming conformance must pass all 16 tests in `libopensfi/cts/CtsV05.c` (hardware-derived SoC check across both APIs, envelope and Transfer List canary bounds checks, manifest validity, Transfer List checksum/tag integrity, and strict/fallback handling of corrupted UPCI wire blobs), paired with Ed25519 signature and rollback rejection tests in `libopensfi/tests/test_core.c` and live boot verification.

---

## 5. Reproducible Upstream Verification Commands

```bash
./opensfi bootstrap --check          # Verify pinned upstream trees & patches
./opensfi build all                  # Build policies, libopensfi, 4 host FWs, Cortex-M7, Linux guests
./opensfi verify --os                # Run unit + iasl + 16-test CTS + 4-FW Linux OS audit + fidelity + sanitize
./opensfi footprint                  # Report ELF/PE section footprints and measured boot latency
```
