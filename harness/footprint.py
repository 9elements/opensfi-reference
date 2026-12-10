#!/usr/bin/env python3
# Copyright 2026 Google LLC
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""openSFI Reference Stack Footprint & Telemetry Analyzer.

Inspects compiled ELF/PE/archive/ROM/wire/guest-Linux artifacts across all four
QEMU targets (ARM64 SBSA TF-A+EDK2, ARM64 SBSA TF-A+U-Boot, x86_64 Q35 EDK2
OVMF, x86_64 Q35 coreboot) using binutils (`size`, `stat`) and parsed logs.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent.parent


def run_size(path: Path, tool: str = "size") -> dict[str, int] | None:
  if not path.exists():
    return None
  try:
    out = subprocess.check_output(
        [tool, "-B", str(path)], text=True, stderr=subprocess.DEVNULL
    )
  except (OSError, subprocess.CalledProcessError):
    return None

  text = data = bss = 0
  rows = 0
  for line in out.splitlines()[1:]:
    parts = line.split()
    if len(parts) >= 4 and parts[0].isdigit():
      text += int(parts[0])
      data += int(parts[1])
      bss += int(parts[2])
      rows += 1
  if rows == 0:
    return None
  return {
      "text": text,
      "data": data,
      "bss": bss,
      "dec": text + data + bss,
      "file_bytes": path.stat().st_size,
  }


def pe_size(path: Path) -> dict[str, int] | None:
  if not path.exists():
    return None
  res = run_size(path, "size")
  if res is not None:
    return res
  return {"file_bytes": path.stat().st_size}


def parse_boot_metrics(log_path: Path) -> dict[str, Any]:
  if not log_path.exists():
    return {}
  content = log_path.read_text(errors="replace")
  metrics: dict[str, Any] = {}

  tl_match = re.search(
      r"Sig=0x([0-9A-Fa-f]+)\s+Ver=(\d+)\s+Used=(\d+)/(\d+)\s+B\s+Checksum=0x([0-9A-Fa-f]+)",
      content,
  )
  if tl_match:
    metrics["tl_sig"] = f"0x{tl_match.group(1)}"
    metrics["tl_ver"] = int(tl_match.group(2))
    metrics["tl_used_bytes"] = int(tl_match.group(3))
    metrics["tl_total_bytes"] = int(tl_match.group(4))
    metrics["tl_checksum"] = f"0x{tl_match.group(5)}"

  prov_match = re.search(
      r"UPCI Provenance:\s+source=(\S+)\s+board=(\S+)\s+schema=(\S+)\s+wire_bytes=(\d+)\s+tags=(\d+)\s+crc32=(\S+)(?:\s+auth=([A-Z0-9_]+))?",
      content,
  )
  if prov_match:
    metrics["upci_source"] = prov_match.group(1)
    metrics["upci_board"] = prov_match.group(2)
    metrics["upci_wire_bytes"] = int(prov_match.group(4))
    metrics["upci_tags"] = int(prov_match.group(5))
    metrics["upci_crc32"] = prov_match.group(6)
    metrics["upci_auth"] = prov_match.group(7) or "UNSIGNED"

  stages = []
  for m in re.finditer(
      r"Stage Telemetry:\s+stage=(\d+)\s+\((.+?)\)\s+iter=(\d+)\s+status=(0x[0-9A-Fa-f]+)\s+elapsed=(\d+)\s+us\s+tl_used=(\d+)\s+B",
      content,
  ):
    stages.append({
        "stage_id": int(m.group(1)),
        "name": m.group(2),
        "iter": int(m.group(3)),
        "status": m.group(4),
        "elapsed_us": int(m.group(5)),
        "tl_used_bytes": int(m.group(6)),
    })
  if stages:
    metrics["stages"] = stages
    metrics["total_val_us"] = sum(s["elapsed_us"] for s in stages)

  pcie_sum = re.search(
      r"PCIe HW Cross-Check Summary:\s+verified=(\d+)\s+mismatch=(\d+)\s+skipped=(\d+)",
      content,
  )
  if pcie_sum:
    metrics["pcie_verified"] = int(pcie_sum.group(1))
    metrics["pcie_mismatch"] = int(pcie_sum.group(2))
    metrics["pcie_skipped"] = int(pcie_sum.group(3))

  metrics["legacy_sip_smcs"] = len(re.findall(r"Legacy SiP SMC invoked", content))

  os_complete = "[OS-AUDIT] COMPLETE" in content
  metrics["os_audit"] = os_complete
  dmi_m = re.search(
      r"\[OS-AUDIT\] smbios\.type17:.*size=([^=]+?)\s+speed=([^=]+?)\s+mfg=OCP-openSFI\s+part=(\S+)",
      content,
  )
  if dmi_m:
    metrics["os_smbios_type17"] = f"{dmi_m.group(1).strip()} @ {dmi_m.group(2).strip()} ({dmi_m.group(3)})"
  t9_matches = re.findall(r"\[OS-AUDIT\] smbios\.type9:", content)
  if t9_matches:
    metrics["os_smbios_type9_count"] = len(t9_matches)
  mcfg_m = re.search(r"\[OS-AUDIT\] acpi\.mcfg: present=1.*ecam_base=(0x[0-9a-fA-F]+)", content)
  if mcfg_m:
    metrics["os_acpi_mcfg_ecam"] = mcfg_m.group(1)
  cedt_m = re.search(r"\[OS-AUDIT\] acpi\.cedt: present=(\d+)(?:\s+len=(\d+)\s+oem=(\S+))?", content)
  if cedt_m:
    metrics["os_acpi_cedt"] = f"yes ({cedt_m.group(2)}B)" if cedt_m.group(1) == "1" else "no"

  return metrics


def collect_report() -> dict[str, Any]:
  report: dict[str, Any] = {
      "archives": {},
      "edk2_modules": {},
      "tfa_objects": {},
      "uboot_objects": {},
      "coreboot_objects": {},
      "upci_wire_blobs": {},
      "guest_linux_images": {},
      "runtime_telemetry": {},
  }

  archives = {
      "libopensfi_common.a (x86_64)": (
          ROOT / "libopensfi/build/libopensfi_common.a",
          "size",
      ),
      "libopensfi_qemu_q35_val.a (x86_64)": (
          ROOT / "libopensfi/build/libopensfi_qemu_q35_val.a",
          "size",
      ),
      "libopensfi_common.a (aarch64)": (
          ROOT / "libopensfi/build-aarch64/libopensfi_common.a",
          "aarch64-linux-gnu-size",
      ),
      "libopensfi_qemu_sbsa_val.a (aarch64)": (
          ROOT / "libopensfi/build-aarch64/libopensfi_qemu_sbsa_val.a",
          "aarch64-linux-gnu-size",
      ),
      "libopensfi_example_val.a (x86_64 external SDK)": (
          ROOT / "build/external-plugin-val/libopensfi_example_val.a",
          "size",
      ),
  }
  for label, (path, tool) in archives.items():
    info = run_size(path, tool)
    if info:
      report["archives"][label] = info

  edk2_mods = {
      "SbsaQemu OpenSfiPei.efi (AARCH64)": (
          ROOT / "build/edk2-ws/Build/SbsaQemu/DEBUG_GCC/AARCH64/OpenSfiPei.efi",
          ROOT / "build/edk2-ws/Build/SbsaQemu/DEBUG_GCC/AARCH64/OpenSfiPkg/OpenSfiPei/OpenSfiPei/DEBUG/OpenSfiPei.dll",
          "aarch64-linux-gnu-size",
      ),
      "SbsaQemu OpenSfiDxe.efi (AARCH64)": (
          ROOT / "build/edk2-ws/Build/SbsaQemu/DEBUG_GCC/AARCH64/OpenSfiDxe.efi",
          ROOT / "build/edk2-ws/Build/SbsaQemu/DEBUG_GCC/AARCH64/OpenSfiPkg/OpenSfiDxe/OpenSfiDxe/DEBUG/OpenSfiDxe.dll",
          "aarch64-linux-gnu-size",
      ),
      "OvmfX64 OpenSfiPei.efi (X64)": (
          ROOT / "build/edk2-ws/Build/OvmfX64/DEBUG_GCC/X64/OpenSfiPei.efi",
          ROOT / "build/edk2-ws/Build/OvmfX64/DEBUG_GCC/X64/OpenSfiPkg/OpenSfiPei/OpenSfiPei/DEBUG/OpenSfiPei.dll",
          "size",
      ),
      "OvmfX64 OpenSfiDxe.efi (X64)": (
          ROOT / "build/edk2-ws/Build/OvmfX64/DEBUG_GCC/X64/OpenSfiDxe.efi",
          ROOT / "build/edk2-ws/Build/OvmfX64/DEBUG_GCC/X64/OpenSfiPkg/OpenSfiDxe/OpenSfiDxe/DEBUG/OpenSfiDxe.dll",
          "size",
      ),
  }
  for label, (efi_path, dll_path, size_tool) in edk2_mods.items():
    info = run_size(dll_path, size_tool) if dll_path.exists() else pe_size(efi_path)
    if info and efi_path.exists():
      info["file_bytes"] = efi_path.stat().st_size
      report["edk2_modules"][label] = info

  tfa_bl2_dir = ROOT / "third_party/tf-a/build/qemu_sbsa/debug/bl2"
  for obj in [
      "sbsa_opensfi.o",
      "QemuSbsaVal.o",
      "TransferList.o",
      "UpciWire.o",
      "SfiCrypto.o",
      "OpenSfiFdtAdapter.o",
      "OpenSfiSmbiosAcpi.o",
  ]:
    info = run_size(tfa_bl2_dir / obj, "aarch64-linux-gnu-size")
    if info:
      report["tfa_objects"][f"TF-A BL2 {obj}"] = info

  ub_dir = ROOT / "build/u-boot/board/emulation/qemu-sbsa"
  for rel in [
      "opensfi_uboot.o",
      "opensfi_core/vals/qemu_sbsa/QemuSbsaVal.o",
      "opensfi_core/src/common/TransferList.o",
      "opensfi_core/src/common/UpciWire.o",
      "opensfi_core/src/common/SfiCrypto.o",
      "opensfi_core/src/common/OpenSfiFdtAdapter.o",
      "opensfi_core/src/common/OpenSfiSmbiosAcpi.o",
  ]:
    info = run_size(ub_dir / rel, "aarch64-linux-gnu-size")
    if info:
      report["uboot_objects"][f"U-Boot {Path(rel).name}"] = info

  cb_build = ROOT / "third_party/coreboot/build"
  for stage in ("romstage", "ramstage"):
    stage_dir = cb_build / stage / "mainboard/emulation/qemu-q35"
    for rel in [
        f"opensfi_cb/opensfi_{stage}.o",
        "opensfi_core/vals/qemu_q35/QemuQ35Val.o",
        "opensfi_core/src/common/TransferList.o",
        "opensfi_core/src/common/UpciWire.o",
        "opensfi_core/src/common/SfiCrypto.o",
        "opensfi_core/src/common/OpenSfiSmbiosAcpi.o",
    ]:
      info = run_size(stage_dir / rel, "size")
      if info:
        report["coreboot_objects"][f"coreboot {stage} {Path(rel).name}"] = info

  policies_dir = ROOT / "build/policies"
  if policies_dir.exists():
    for bin_file in sorted(
        list(policies_dir.glob("*.upci.bin")) + list(policies_dir.glob("*.upci.sbin"))
    ):
      report["upci_wire_blobs"][bin_file.name] = bin_file.stat().st_size

  guest_files = {
      "x86_64 bzImage": ROOT / "build/buildroot-x86_64/images/bzImage",
      "x86_64 rootfs.cpio.gz": ROOT / "build/buildroot-x86_64/images/rootfs.cpio.gz",
      "aarch64 Image": ROOT / "build/buildroot-aarch64/images/Image",
      "aarch64 rootfs.cpio.gz": ROOT / "build/buildroot-aarch64/images/rootfs.cpio.gz",
      "coreboot.rom": ROOT / "build/coreboot/coreboot.rom",
      "u-boot.bin (ARM64 sbsa-ref)": ROOT / "build/u-boot/u-boot.bin",
  }
  for label, path in guest_files.items():
    if path.exists():
      report["guest_linux_images"][label] = path.stat().st_size

  logs = {
      "sbsa_edk2_baseline": ROOT / "build/sbsa/scen_a_baseline.log",
      "sbsa_edk2_dynamic": ROOT / "build/sbsa/scen_b_dynamic.log",
      "sbsa_edk2_degraded": ROOT / "build/sbsa/scen_c_degraded.log",
      "sbsa_edk2_rollback": ROOT / "build/sbsa/scen_d_rollback.log",
      "sbsa_edk2_numa": ROOT / "build/sbsa/scen_e_numa.log",
      "sbsa_uboot_baseline": ROOT / "build/u-boot/scen_a_baseline.log",
      "sbsa_uboot_dynamic": ROOT / "build/u-boot/scen_b_dynamic.log",
      "sbsa_uboot_degraded": ROOT / "build/u-boot/scen_c_degraded.log",
      "sbsa_uboot_rollback": ROOT / "build/u-boot/scen_d_rollback.log",
      "q35_edk2_baseline": ROOT / "build/ovmf/scen_a_baseline.log",
      "q35_edk2_dynamic": ROOT / "build/ovmf/scen_b_dynamic.log",
      "q35_edk2_degraded": ROOT / "build/ovmf/scen_c_degraded.log",
      "q35_edk2_rollback": ROOT / "build/ovmf/scen_e_rollback.log",
      "q35_edk2_reset": ROOT / "build/ovmf/scen_f_reset.log",
      "q35_coreboot_baseline": ROOT / "build/coreboot/scen_a_baseline.log",
      "q35_coreboot_dynamic": ROOT / "build/coreboot/scen_b_dynamic.log",
      "q35_coreboot_degraded": ROOT / "build/coreboot/scen_c_degraded.log",
      "q35_coreboot_rollback": ROOT / "build/coreboot/scen_d_rollback.log",
      "q35_coreboot_reset": ROOT / "build/coreboot/scen_e_reset.log",
  }
  for name, log_path in logs.items():
    m = parse_boot_metrics(log_path)
    if m:
      report["runtime_telemetry"][name] = m

  return report


def render_markdown(report: dict[str, Any]) -> str:
  lines = ["# openSFI Reference Implementation Footprint & Telemetry Report", ""]

  def add_size_table(title: str, mapping: dict[str, dict[str, int]]) -> None:
    if not mapping:
      return
    lines.append(f"## {title}")
    lines.append("")
    lines.append("| Artifact | `.text` (B) | `.data` (B) | `.bss` (B) | Total RAM/Code (B) | File (B) |")
    lines.append("| :--- | ---: | ---: | ---: | ---: | ---: |")
    for label, v in mapping.items():
      lines.append(
          f"| `{label}` | {v.get('text', '-')} | {v.get('data', '-')} | "
          f"{v.get('bss', '-')} | {v.get('dec', '-')} | {v.get('file_bytes', '-')} |"
      )
    lines.append("")

  add_size_table("Freestanding `libopensfi` Static Archives", report["archives"])
  add_size_table("EDK2 `OpenSfiPkg` Modules (DEBUG_GCC)", report["edk2_modules"])
  add_size_table("TF-A BL2 openSFI Objects (AArch64)", report["tfa_objects"])
  add_size_table("U-Boot openSFI Objects (AArch64)", report["uboot_objects"])
  add_size_table("coreboot openSFI Objects (x86)", report["coreboot_objects"])

  if report["upci_wire_blobs"]:
    lines.append("## Compiled UPCI v0.2 Wire Blobs & Signed Envelopes")
    lines.append("")
    lines.append("| Wire Artifact | Size (B) |")
    lines.append("| :--- | ---: |")
    for name, sz in report["upci_wire_blobs"].items():
      lines.append(f"| `{name}` | {sz} |")
    lines.append("")

  if report["guest_linux_images"]:
    lines.append("## Guest Linux Verification Artifacts & Firmware ROMs")
    lines.append("")
    lines.append("| Artifact | Size (B) | Size (MiB) |")
    lines.append("| :--- | ---: | ---: |")
    for name, sz in report["guest_linux_images"].items():
      lines.append(f"| `{name}` | {sz} | {sz / (1024 * 1024):.2f} |")
    lines.append("")

  if report["runtime_telemetry"]:
    lines.append("## Measured QEMU Boot Telemetry & Linux OS Handoff")
    lines.append("")
    lines.append(
        "| Scenario | UPCI Source | Auth | Board | TL Used (B) | SMCs | Type 9 | CEDT | Linux SMBIOS Type 17 |"
    )
    lines.append("| :--- | :--- | :--- | :--- | ---: | ---: | ---: | :---: | :--- |")
    for name, m in report["runtime_telemetry"].items():
      tl_str = f"{m.get('tl_used_bytes', '-')}/{m.get('tl_total_bytes', '-')}"
      t9_str = str(m.get("os_smbios_type9_count", "-"))
      cedt_str = m.get("os_acpi_cedt", "-")
      os_dmi = m.get("os_smbios_type17", "n/a")
      lines.append(
          f"| `{name}` | `{m.get('upci_source', '-')}` | `{m.get('upci_auth', '-')}` | "
          f"`{m.get('upci_board', '-')}` | {tl_str} | {m.get('legacy_sip_smcs', 0)} | "
          f"{t9_str} | {cedt_str} | `{os_dmi}` |"
      )
    lines.append("")

  return "\n".join(lines)


def main() -> int:
  report = collect_report()
  out_dir = ROOT / "build/reports"
  out_dir.mkdir(parents=True, exist_ok=True)
  (out_dir / "footprint.json").write_text(json.dumps(report, indent=2) + "\n")
  md = render_markdown(report)
  (out_dir / "footprint.md").write_text(md + "\n")
  print(md)
  return 0


if __name__ == "__main__":
  sys.exit(main())
