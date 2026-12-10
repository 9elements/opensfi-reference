# Platform Scoping Matrix & Architectural Bring-Up Guide

This document maps the openSFI reference architecture (UPCI v0.2 + FAS v0.5 + `0x4A0FB10B` Firmware Handoff v2 Transfer List) across verified virtual/FVP substrates and general server silicon boot architectures, showing how integrators deploy openSFI incrementally via a **Southbound Adapter VAL** without waiting on closed pre-reset silicon ROMs.

---

## 1. Verified Reference Substrates (100% Public Upstream)

Two CPU architectures (`x86_64`, `aarch64`), four host firmwares (`EDK2`, `coreboot`, `U-Boot`, `EDK2 SgiPkg`), and both FAS execution profiles (Host-Orchestrated and Pre-AP Co-Processor), sharing unmodified freestanding `libopensfi`, canonical UPCI v0.2 wire blobs, RFC 8032 Ed25519 signing, and Linux 6.12 verification:

| Target | Arch | Execution Profile | Host FW | Shared VAL / Silicon Layer | Dynamic Policy Transport | Verified Linux 6.12 OS Handoff |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `sbsa` | ARM64 | Co-Processor / Pre-AP (TF-A BL2) | EDK2 `SbsaQemu` | `QemuSbsaVal` | `flash1` + 255 MiB (`.upci.sbin`) | `dmidecode -t 17/-t 9`, `MCFG`, `CEDT`, `SFIPCIE `, `SFIPERIP`, 2-node NUMA, 0 legacy SMCs |
| `uboot-sbsa` | ARM64 | Co-Processor / Pre-AP (TF-A BL2) | U-Boot `qemu-arm-sbsa` | `QemuSbsaVal` | `flash1` + 255 MiB (`.upci.sbin`) | `dmidecode -t 17/-t 9`, `MCFG`, `CEDT`, `SFIPCIE `, `SFIPERIP`, 0 legacy SMCs |
| `ovmf` | x86_64 | Host-Orchestrated | EDK2 `OvmfPkgX64` | `QemuQ35Val` | QEMU `fw_cfg` (`.upci.sbin`) | `dmidecode -t 17/-t 9`, `MCFG`, `CEDT`, `SFIPCIE `, `SFIPERIP`, `lspci SltCtl`, live `0xCF9` warm reset |
| `coreboot` | x86_64 | Host-Orchestrated | coreboot `qemu-q35` | `QemuQ35Val` | QEMU `fw_cfg` (`.upci.sbin`) | `dmidecode -t 17/-t 9`, `MCFG`, `CEDT`, `SFIPCIE `, `SFIPERIP`, `lspci SltCtl`, live `0xCF9` warm reset |
| `arm-rdv3` | ARM64 | Pre-AP Cortex-M7 SCP + RME BL2 Relay | EDK2 `SgiPkg/RdV3` (`RD-INFRA-2024.12.20`) | SCP `libopensfi` (+14 KiB) + `OpenSfiRdV3ValDxeLib` | AP Shared SRAM `0x00030000` (`.upci.sbin`) | 3-boot zero-rebuild: IO Macro 3 gated OFF (`32` `lspci` devs) -> ON (`37` devs, `+5` on `bus 0f-11` incl. RPs & AHCI) -> tampered revert (`32` devs), `0` ACPI errors |

---

## 2. General Server Integration Patterns

### Two-Layer Repository Split
- **Public / Reference Layer:** Core `libopensfi`, `upcic`, silicon-agnostic host firmware (`OpenSfiPkg`, `coreboot`, `U-Boot`, `TF-A`, `SCP-firmware` reference integrations), and public virtual/FVP targets.
- **Out-of-Tree Integrator Layer (`examples/external-plugin/`):** Out-of-tree `upcic.plugins` Python entry points plus a platform-specific Southbound Adapter VAL, keeping board topology YAMLs and vendor-specific silicon hooks decoupled from core host firmware.

| Server Boot Archetype | Execution Profile | Northbound (Host FW) | Southbound Adapter Strategy | Typical Vendor Boundary Considerations |
| :--- | :--- | :--- | :--- | :--- |
| **Host-Orchestrated x86_64 (PEI/Romstage -> DXE/Ramstage)** | `HOST_ORCHESTRATED` | EDK2 `OpenSfiPei`/`OpenSfiDxe` or coreboot `romstage`/`ramstage` | `upcic.plugins` compiles YAML into build-time or PEI-consumed native port/memory descriptors; Southbound VAL wraps native silicon init and packs outputs into `0x4A0FB10B` Transfer List | Closed pre-DRAM binary blobs cannot emit Transfer Lists directly; SerDes lane tuning and stepping errata stay isolated inside Tier 1 `vendor_extensions` (`0x2000–0x2FFF`) |
| **Hybrid Pre-Reset + Host-Orchestrated Server** | Hybrid (`PEP` + `HOST_ORCHESTRATED`) | EDK2 or coreboot | Pre-reset silicon controller executes DRAM/early IO init; host-side VAL consumes verified `.upci.sbin`, programs host-visible PCIe/IO/topology config, and triggers `SFI_STATUS_RESET_REQUIRED` when early-boot silicon settings must converge across a cold reset | Pre-reset SPI/NVRAM configuration blocks require either co-processor mailbox ingestion or a two-pass `SFI_STATUS_RESET_REQUIRED` convergence cycle |
| **Pre-AP Co-Processor ARM64 (SCP/MC + TF-A + EDK2/U-Boot)** | `COPROCESSOR_PRE_AP` | EDK2 (`PrePi`/DXE) or U-Boot (`CONFIG_BLOBLIST=y`) | Freestanding `libopensfi` runs on the pre-AP controller (e.g., Cortex-M7 SCP) to verify `.upci.sbin`, drive fabric/PCIe setup before AP release, and emit `0x4A0FB10B` Transfer List; TF-A BL2 relays across Root/NS isolation boundaries if RME is enabled | Isolated Root/Secure SRAM regions require an EL3 (BL2) relay into reserved Non-Secure DRAM to preserve Arm RME APU boundaries |

---

## 3. Architectural Requirements Validated Across Reference Substrates

Developing and cross-testing `libopensfi` across x86_64, ARM64, Cortex-M7 SCP, and Arm RME (`FVP_RD_V3`) surfaced five architectural requirements built directly into the reference library:

1. **Zero-Stack Variable-Length CPU Topology (`XferListReserveEntry`):** Fixed stack arrays (`Cpus[64]`) truncate high-core-count servers and overflow tight 4–16 KiB pre-AP/BL2 SRAM stacks. Two-pass streaming directly into the Transfer List removes fixed core caps with zero stack array overhead.
2. **Devicetree `status = "disabled"` & NUMA Memory Filtering:** Co-processor-patched FDTs often retain fused-off CPU nodes and unpopulated memory banks marked `status = "disabled"` alongside `numa-node-id` properties. `OpenSfiFdtAdapter` defers node emission until `FDT_TAG_END_NODE` so property ordering never leaks disabled resources and emits `0x1008` `NUMA_AFFINITY` entries directly.
3. **Upstream EDK2 `ArmTransferListLib` Binary Interoperability:** Keeping all openSFI tags within `0x1000–0x2FFF` (`TagIDHigh == 0`) ensures byte-exact wire compatibility with upstream EDK2 `ArmPkg/Library/ArmTransferListLib` (`TlGetFirstEntry` / `TlGetNextEntry` / `TlFindFirstEntry`).
4. **RME-Safe Pre-AP Transfer List Relay:** On Arm Confidential Compute Architecture (RME/CCA) systems such as `FVP_RD_V3`, AP Shared SRAM is restricted to Root PAS. Staging `.upci.sbin` and the SCP-emitted Transfer List in Root SRAM and relaying the Transfer List into reserved Non-Secure DRAM inside TF-A BL2 preserves full `noc_s3` APU isolation without weakening security boundaries.
5. **Native DRAM vs. CXL Type 3 Memory Separation:** Keeping `0x1003` resource descriptors scoped distinctly between native DRAM and CXL Type 3 memory pools prevents boot-time host firmware from allocating persistent firmware tables into hot-pluggable or volatile CXL pools.

---

## 4. Recommended Bring-Up Order for New Platforms

1. **Stage 0 (Zero-Risk Shadow Observer):** Link unmodified `libopensfi` + silicon-agnostic `OpenSfiDxe` (or coreboot/U-Boot consumer) on target platform with existing silicon init unchanged. Validate Transfer List checksum, upstream parser interop, PCIe/CXL topology capture, and Ed25519 verification latency.
2. **Stage 1 (`upcic.plugins` Inbound Board Config):** Implement an out-of-tree `upcic.plugins` backend (cloned from `examples/external-plugin/upcic_silicon_example`) and run automated 1:1 structural/binary parity tests against existing static board tables before flashing.
3. **Stage 2 (Dynamic Signed Policy & Reset Convergence):** Enable runtime signed `.upci.sbin` ingress via the platform's staging channel (flash partition, shared SRAM, or BMC transport), exercising `DYNAMIC_WIRE`, `SFI_STATUS_RESET_REQUIRED` convergence where needed, and fail-closed `DEGRADED_FALLBACK` on signature tamper or rollback violation.
4. **Stage 3 (Multi-Board Reuse Proof):** Swap only the board YAML / signed `.upci.sbin` across two board topologies on the same silicon family with zero changes to the VAL or host firmware binary.
