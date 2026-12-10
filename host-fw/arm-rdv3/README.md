# Arm Neoverse RD-V3 FVP Integration (Pre-AP Co-Processor Profile)

This directory contains the openSFI + UPCI integration for Arm's public **Neoverse-V3 Reference Design FVP (`FVP_RD_V3`)** running the **`RD-INFRA-2024.12.20`** firmware stack (RSE TF-M + Cortex-M7 `SCP-firmware` + TF-A BL1/BL2/BL31 with RME/CCA + Hafnium S-EL2 SPMC + RMM + EDK2 `SgiPkg/RdV3` + Linux 6.12).

## Architecture

1. **Pre-AP Policy Ingress & Execution (Cortex-M7 SCP):**
   - `patches/scp_firmware_opensfi.patch` embeds freestanding `libopensfi` directly into Cortex-M7 `SCP-firmware` (+14 KiB flash footprint).
   - SCP reads an optional signed `.upci.sbin` blob staged in AP Shared SRAM (`0x00030000`, accessed via existing `ATU_REGION_IDX_SHARED_SRAM`), verifies Ed25519 against the compiled-in public key, dynamically enables or gates **IO Macro 3** in `mod_pcie_setup` before CMN-Cyprus / IO Block NCI / `SDS_PCIE_MMAP` programming, and publishes a canonical `0x4A0FB10B` Transfer List v2 at `0x00034000`.
2. **RME-Compliant Root-to-NS Transfer List Relay (TF-A BL2):**
   - `patches/tfa_rdv3_opensfi_bl2_relay.patch` relays SCP's Transfer List v2 from Root-only `arsm_sram` (`0x00034000`) into reserved `NT_FW_CONFIG` Non-Secure DRAM (`0xF3008000`) in Root EL3 without weakening Arm RME `noc_s3` APU isolation.
3. **Silicon-Agnostic Host Firmware DXE (`host-fw/edk2/OpenSfiPkg` + `OpenSfiRdV3ValDxeLib`):**
   - Uses the single shared `host-fw/edk2/OpenSfiPkg/` package (`OpenSfiValDxe/OpenSfiValDxe.inf`, `ScopeStyle=4` `\_SB.PCI<idx>`) and `OpenSfiVal` protocol/library headers with zero silicon vendor dependencies.
   - `patches/edk2_platforms_rdv3_opensfi.patch` adds `Platform/ARM/SgiPkg/Library/OpenSfiRdV3ValDxeLib`, validates `MIDR_EL1` (`0x410FD840` Neoverse-V3) and the relayed Transfer List at `0xF3008000`, marks `OSIP.MIP(SCP)` and `OSIP.ARP(SCP_PCIE)` as `PRE_COMPLETED`, and lets `OpenSfiValDxe` emit dynamic SMBIOS Type 9 and `SFIPCIE `/`SFIPERIP` ACPI SSDTs.

## Reproducing the 3-Boot Zero-Rebuild Proof

1. Initialize an upstream `RD-INFRA-2024.12.20` workspace for `rdv3` per Arm's Neoverse Reference Design documentation.
2. Apply the three patches (`scp_firmware_opensfi.patch` in `scp/`, `tfa_rdv3_opensfi_bl2_relay.patch` in `tf-a/`, `edk2_platforms_rdv3_opensfi.patch` in `uefi/edk2/edk2-platforms/`) and symlink `host-fw/edk2/OpenSfiPkg` into `uefi/edk2/OpenSfiPkg` (ensure `build/policies` exists so the `GeneratedPolicies` symlink resolves).
3. Compile and sign the two RD-V3 policies (`upcic/boards/arm_rdv3_baseline.yaml` with `rollback=1` and `upcic/boards/arm_rdv3_alt_io3.yaml` with `rollback=2`) using `./opensfi policy compile -o <out_dir>` (which writes `arm-rdv3-opensfi-baseline.upci.bin` and `arm-rdv3-opensfi-alt-io3.upci.bin`) and `./opensfi policy sign` with the demo Ed25519 key (`upcic/keys/opensfi_demo_ed25519.pem`), then create a tampered copy by flipping 1 signature byte.
4. Build `tf_m_flash.bin` and `fip-uefi.bin` **once**, then run `run_rdv3.sh` three times swapping only `--policy`:
   - **Boot 1 (`baseline`):** SCP gates IO Macro 3 off -> 3 root bridges (`PcieRoot(0x0..2)`), 32 Linux `lspci` devices, 3 Type 9 slots, `SFIPCIE ` + `SFIPERIP`, 0 ACPI errors.
   - **Boot 2 (`alt_io3`):** SCP enables IO Macro 3 in CMN-Cyprus/NCI/`SDS_PCIE_MMAP` -> 4 root bridges (`PcieRoot(0x0..3)`), 37 Linux `lspci` devices (+5 devices on `bus 0000:0f..11` including two root ports and an AHCI SATA controller), 4 Type 9 slots, `SFIPERIP` adds `RISER_INLET_TEMP 0x48` + expanded `0x13B5` VEXT, 0 ACPI errors.
   - **Boot 3 (`tampered`):** SCP rejects Ed25519 -> `DEGRADED_FALLBACK` -> reverts IO Macro 3 off -> 3 root bridges, 32 `lspci` devices (`bus 0f..11` vanishes), 3 Type 9 slots, 0 ACPI errors.
