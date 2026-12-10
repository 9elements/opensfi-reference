#!/usr/bin/env python3
# Copyright 2026 Google LLC
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Command-line interface for the OCP openSFI (FAS v0.5) & UPCI (v0.2) stack."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

import click
import yaml

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "upcic") not in sys.path:
  sys.path.insert(0, str(ROOT / "upcic"))
if str(ROOT / "harness") not in sys.path:
  sys.path.insert(0, str(ROOT / "harness"))

import footprint as fp_mod  # noqa: E402
from upcic.ir import IrValidationError, build_platform_ir  # noqa: E402
from upcic.models import UpciPlatformPolicy  # noqa: E402
from upcic.plugins import discover_plugins, load_target_descriptor  # noqa: E402
from upcic.wire import (  # noqa: E402
    decode_wire_blob,
    sign_wire_blob,
    unwrap_signed_envelope,
)


CTX_SETTINGS = {
    "help_option_names": ["-h", "--help"],
    "max_content_width": 100,
}

# Artifact locations
UPCIC_BIN = ROOT / "upcic/.venv/bin/upcic"
PYTEST_BIN = ROOT / "upcic/.venv/bin/pytest"
DEMO_ED25519_KEY = ROOT / "upcic/keys/opensfi_demo_ed25519.pem"
DEMO_ED25519_KEY_K2 = ROOT / "upcic/keys/opensfi_demo_ed25519_k2.pem"
DEMO_ED25519_KEY_K3_REV = ROOT / "upcic/keys/opensfi_demo_ed25519_k3_revoked.pem"
CORTEX_M7_ELF = ROOT / "build/cortex-m7/opensfi_mc_m7.elf"
POLICIES_DIR = ROOT / "build/policies"
SBSA_FLASH0 = ROOT / "build/sbsa/flash0.img"
SBSA_FLASH1 = ROOT / "build/sbsa/flash1.img"
SBSA_UBOOT_BIN = ROOT / "build/u-boot/u-boot.bin"
SBSA_UBOOT_FLASH1 = ROOT / "build/u-boot/flash1_uboot.img"
SBSA_SHELL_EFI = ROOT / "build/edk2-ws/Build/SbsaQemu/DEBUG_GCC/AARCH64/Shell.efi"
SBSA_POLICY_FLASH_OFFSET = 0x0FF00000  # 255 MiB offset inside 256 MiB flash1.img
OVMF_CODE = ROOT / "build/ovmf/OVMF_CODE.fd"
COREBOOT_ROM = ROOT / "build/coreboot/coreboot.rom"
LINUX_X86_KERNEL = ROOT / "build/buildroot-x86_64/images/bzImage"
LINUX_X86_INITRD = ROOT / "build/buildroot-x86_64/images/rootfs.cpio.gz"
LINUX_ARM64_KERNEL = ROOT / "build/buildroot-aarch64/images/Image"
LINUX_ARM64_INITRD = ROOT / "build/buildroot-aarch64/images/rootfs.cpio.gz"
SBSA_ESP_AUDIT = ROOT / "build/sbsa/os_esp.img"
SBSA_ESP_INTERACTIVE = ROOT / "build/sbsa/os_esp_interactive.img"


def fmt_bytes(size: int) -> str:
  if size >= 1024 * 1024:
    return f"{size / (1024 * 1024):.1f} MiB"
  if size >= 1024:
    return f"{size / 1024:.1f} KiB"
  return f"{size} B"


def print_table(headers: list[str], rows: list[list[str]]) -> None:
  widths = [len(h) for h in headers]
  for row in rows:
    for idx, cell in enumerate(row):
      widths[idx] = max(widths[idx], len(cell))
  fmt = "  ".join(f"{{:<{w}}}" for w in widths)
  click.echo(fmt.format(*headers))
  click.echo("  ".join("-" * w for w in widths))
  for row in rows:
    click.echo(fmt.format(*row))


def run_cmd(
    cmd: list[str],
    cwd: Path = ROOT,
    timeout: int | None = None,
    stream: bool = False,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
  if stream:
    proc = subprocess.run(cmd, cwd=str(cwd), env=env, timeout=timeout, text=True)
    return subprocess.CompletedProcess(cmd, proc.returncode, stdout="", stderr="")
  return subprocess.run(
      cmd,
      cwd=str(cwd),
      env=env,
      text=True,
      stdout=subprocess.PIPE,
      stderr=subprocess.STDOUT,
      timeout=timeout,
  )


def run_qemu_capture(
    cmd: list[str],
    log_path: Path,
    timeout_s: int,
    stream_output: bool = False,
) -> tuple[str, int | None, float]:
  """Run QEMU with `-serial file:<log_path>` and optionally stream live output."""
  log_path.parent.mkdir(parents=True, exist_ok=True)
  if log_path.exists():
    log_path.unlink()

  t0 = time.monotonic()
  proc = subprocess.Popen(
      cmd,
      cwd=str(ROOT),
      stdout=subprocess.DEVNULL,
      stderr=subprocess.DEVNULL,
  )

  read_pos = 0
  rc: int | None = None
  try:
    while True:
      if stream_output and log_path.exists():
        with log_path.open("rb") as fh:
          fh.seek(read_pos)
          chunk = fh.read()
          if chunk:
            read_pos += len(chunk)
            sys.stdout.write(chunk.decode("utf-8", errors="replace"))
            sys.stdout.flush()

      rc = proc.poll()
      if rc is not None:
        break
      if time.monotonic() - t0 >= timeout_s:
        proc.terminate()
        try:
          proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
          proc.kill()
          proc.wait()
        rc = None
        break
      time.sleep(0.05)
  except KeyboardInterrupt:
    proc.terminate()
    proc.wait()
    raise

  if stream_output and log_path.exists():
    with log_path.open("rb") as fh:
      fh.seek(read_pos)
      tail = fh.read()
      if tail:
        sys.stdout.write(tail.decode("utf-8", errors="replace"))
        sys.stdout.flush()

  elapsed = time.monotonic() - t0
  text = log_path.read_text(errors="replace") if log_path.exists() else ""
  return text, rc, elapsed


def prepare_corrupted_blob(target: str = "q35") -> Path:
  if target in {"sbsa", "uboot-sbsa"}:
    src = POLICIES_DIR / "qemu-sbsa-alt-policy.upci.sbin"
    dst = ROOT / "build/sbsa/corrupted.upci.sbin"
  else:
    src = POLICIES_DIR / "qemu-q35-alt-policy.upci.sbin"
    if not src.exists():
      src = POLICIES_DIR / "qemu-q35-alt-policy.upci.bin"
    dst = ROOT / "build/ovmf/corrupted.upci.sbin"
  dst.parent.mkdir(parents=True, exist_ok=True)
  data = bytearray(src.read_bytes())
  # Flip an Ed25519 signature byte (offset 30) to verify fail-closed rejection
  flip_idx = 30 if len(data) > 88 else len(data) - 1
  data[flip_idx] ^= 0xFF
  dst.write_bytes(data)
  return dst


def prepare_sbsa_flash1_with_policy(base_flash1: Path, policy_blob: Path, out_flash1: Path) -> Path:
  """Create a 256 MiB copy of flash1 with policy_blob staged at offset 255 MiB."""
  out_flash1.parent.mkdir(parents=True, exist_ok=True)
  shutil.copy2(base_flash1, out_flash1)
  blob = policy_blob.read_bytes()
  if len(blob) > 0x10000:
    raise click.ClickException(f"Staged SBSA policy exceeds 64 KiB window: {len(blob)} B")
  with out_flash1.open("r+b") as fh:
    fh.seek(SBSA_POLICY_FLASH_OFFSET)
    fh.write(b"\x00" * 0x10000)
    fh.seek(SBSA_POLICY_FLASH_OFFSET)
    fh.write(blob)
  return out_flash1


def has_linux_x86() -> bool:
  return LINUX_X86_KERNEL.exists() and LINUX_X86_INITRD.exists()


def has_linux_arm64() -> bool:
  return LINUX_ARM64_KERNEL.exists() and LINUX_ARM64_INITRD.exists() and SBSA_SHELL_EFI.exists()


def build_sbsa_esp_image(interactive: bool = False) -> Path:
  """Package AArch64 UEFI Shell, U-Boot uEnv.txt, Linux Image, and initramfs."""
  for req in (LINUX_ARM64_KERNEL, LINUX_ARM64_INITRD, SBSA_SHELL_EFI):
    if not req.exists():
      raise click.ClickException(f"Missing artifact required for SBSA ESP: {req.relative_to(ROOT)}")

  out_img = SBSA_ESP_INTERACTIVE if interactive else SBSA_ESP_AUDIT
  out_img.parent.mkdir(parents=True, exist_ok=True)

  cmdline = "console=ttyAMA0,115200 acpi=force opensfi.audit=1"
  if not interactive:
    cmdline += " opensfi.poweroff=1"

  startup_script = (
      "@echo -off\r\n"
      f"fs0:\\Image initrd=\\rootfs.cpio.gz {cmdline}\r\n"
  )
  uenv_text = f"bootargs={cmdline}\n"

  total_bytes = (
      LINUX_ARM64_KERNEL.stat().st_size
      + LINUX_ARM64_INITRD.stat().st_size
      + SBSA_SHELL_EFI.stat().st_size
  )
  img_mb = max(36, int((total_bytes / (1024 * 1024)) + 16))

  if out_img.exists():
    out_img.unlink()

  with tempfile.TemporaryDirectory() as tmpdir:
    nsh_path = Path(tmpdir) / "startup.nsh"
    uenv_path = Path(tmpdir) / "uEnv.txt"
    nsh_path.write_text(startup_script, encoding="ascii")
    uenv_path.write_text(uenv_text, encoding="ascii")

    for step in (
        ["truncate", "-s", f"{img_mb}M", str(out_img)],
        ["mkfs.vfat", "-F", "32", "-n", "OPENSFI", str(out_img)],
        ["mmd", "-i", str(out_img), "::/EFI", "::/EFI/BOOT"],
        ["mcopy", "-o", "-i", str(out_img), str(SBSA_SHELL_EFI), "::/EFI/BOOT/BOOTAA64.EFI"],
        ["mcopy", "-o", "-i", str(out_img), str(LINUX_ARM64_KERNEL), "::/Image"],
        ["mcopy", "-o", "-i", str(out_img), str(LINUX_ARM64_INITRD), "::/rootfs.cpio.gz"],
        ["mcopy", "-o", "-i", str(out_img), str(nsh_path), "::/startup.nsh"],
        ["mcopy", "-o", "-i", str(out_img), str(uenv_path), "::/uEnv.txt"],
    ):
      res = run_cmd(step)
      if res.returncode != 0:
        raise click.ClickException(f"ESP packaging failed ({' '.join(step)}):\n{res.stdout}")

  return out_img


def resolve_policy_blob(target: str, scenario: str, explicit_policy: Path | None) -> Path | None:
  if explicit_policy is not None:
    return explicit_policy
  if scenario == "dynamic":
    if target in {"sbsa", "uboot-sbsa"}:
      return POLICIES_DIR / "qemu-sbsa-alt-policy.upci.sbin"
    return POLICIES_DIR / "qemu-q35-alt-policy.upci.sbin"
  if scenario == "rollback":
    if target in {"sbsa", "uboot-sbsa"}:
      return POLICIES_DIR / "qemu-sbsa-alt-policy.rollback0.upci.sbin"
    return POLICIES_DIR / "qemu-q35-alt-policy.rollback0.upci.sbin"
  if scenario == "reset":
    return POLICIES_DIR / "qemu-q35-reset-reconfig.upci.sbin"
  if scenario == "degraded":
    return prepare_corrupted_blob(target)
  return None


def build_qemu_command(
    target: str,
    scenario: str,
    policy_blob: Path | None,
    use_os: bool,
    interactive: bool,
    log_path: Path | None,
) -> list[str]:
  if target in {"sbsa", "uboot-sbsa"}:
    base_flash1 = SBSA_FLASH1 if target == "sbsa" else SBSA_UBOOT_FLASH1
    if not (SBSA_FLASH0.exists() and base_flash1.exists()):
      raise click.ClickException(f"{target} firmware missing. Run: ./opensfi build {target}")

    flash1 = base_flash1
    if policy_blob is not None:
      stage_dir = ROOT / ("build/sbsa" if target == "sbsa" else "build/u-boot")
      flash1 = prepare_sbsa_flash1_with_policy(
          base_flash1, policy_blob, stage_dir / f"flash1_{scenario}.img"
      )

    cmd = [
        "qemu-system-aarch64",
        "-M", "sbsa-ref",
        "-cpu", "neoverse-n1",
        "-smp", "4",
        "-m", "2048",
    ]
    if scenario == "numa":
      cmd += [
          "-object", "memory-backend-ram,id=m0,size=1024M",
          "-object", "memory-backend-ram,id=m1,size=1024M",
          "-numa", "node,nodeid=0,cpus=0-1,memdev=m0",
          "-numa", "node,nodeid=1,cpus=2-3,memdev=m1",
      ]
    cmd += [
        "-drive", f"if=pflash,format=raw,file={SBSA_FLASH0}",
        "-drive", f"if=pflash,format=raw,file={flash1}",
    ]
    if use_os:
      esp = build_sbsa_esp_image(interactive=interactive)
      cmd += [
          "-drive", f"if=none,id=esp,format=raw,file={esp}",
          "-device", "ide-hd,drive=esp",
      ]

  elif target == "ovmf":
    if not OVMF_CODE.exists():
      raise click.ClickException("OVMF firmware missing. Run: ./opensfi build ovmf")
    if scenario == "i440fx":
      cmd = [
          "qemu-system-x86_64",
          "-machine", "pc",
          "-smp", "2",
          "-m", "1024",
          "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
      ]
    else:
      cmd = [
          "qemu-system-x86_64",
          "-machine", "q35",
          "-smp", "4",
          "-m", "2048",
          "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
          "-device", "pcie-root-port,id=rp0,slot=1,chassis=1,bus=pcie.0,addr=0x3",
          "-device", "pcie-root-port,id=rp1,slot=2,chassis=2,bus=pcie.0,addr=0x4",
      ]
      if policy_blob is not None:
        cmd += ["-fw_cfg", f"name=opt/opensfi/upci_policy,file={policy_blob}"]
      if use_os:
        if not has_linux_x86():
          raise click.ClickException("x86_64 Linux image missing. Run: ./opensfi build linux-x86")
        cmdline = "console=ttyS0,115200 opensfi.audit=1"
        if not interactive:
          cmdline += " opensfi.poweroff=1"
        cmd += [
            "-kernel", str(LINUX_X86_KERNEL),
            "-initrd", str(LINUX_X86_INITRD),
            "-append", cmdline,
        ]

  elif target == "coreboot":
    if not COREBOOT_ROM.exists():
      raise click.ClickException("coreboot ROM missing. Run: ./opensfi build coreboot")
    cmd = [
        "qemu-system-x86_64",
        "-machine", "q35",
        "-smp", "4",
        "-m", "2048",
        "-bios", str(COREBOOT_ROM),
        "-device", "pcie-root-port,id=rp0,slot=1,chassis=1,bus=pcie.0,addr=0x3",
        "-device", "pcie-root-port,id=rp1,slot=2,chassis=2,bus=pcie.0,addr=0x4",
    ]
    if policy_blob is not None:
      cmd += ["-fw_cfg", f"name=opt/opensfi/upci_policy,file={policy_blob}"]
    if use_os:
      mode_str = "audit" if interactive else "audit-poweroff"
      cmd += ["-fw_cfg", f"name=opt/opensfi/os_mode,string={mode_str}"]
  else:
    raise click.ClickException(f"Unsupported target: {target}")

  if interactive:
    cmd += ["-nographic"]
  else:
    if log_path is None:
      raise click.ClickException("Internal error: log_path required for non-interactive QEMU run")
    cmd += [
        "-display", "none",
        "-monitor", "none",
        "-serial", f"file:{log_path}",
    ]
    if scenario != "reset":
      cmd += ["-no-reboot"]
  return cmd


# ---------------------------------------------------------------------------
# Build Helpers
# ---------------------------------------------------------------------------

def do_build_policies() -> None:
  click.echo("[build] policies (UPCI v0.2 wire blobs, Ed25519 signed envelopes, and docs)")
  POLICIES_DIR.mkdir(parents=True, exist_ok=True)
  jobs = [
      ("upcic/boards/qemu_sbsa_server.yaml", "opensfi:wire", "qemu_sbsa"),
      ("upcic/boards/qemu_sbsa_alt_policy.yaml", "opensfi:wire", "qemu_sbsa"),
      ("upcic/boards/qemu_q35_baseline.yaml", "opensfi:wire", "qemu_q35"),
      ("upcic/boards/qemu_q35_alt_policy.yaml", "opensfi:wire", "qemu_q35"),
      ("upcic/boards/qemu_q35_reset_reconfig.yaml", "opensfi:wire", "qemu_q35"),
      ("upcic/boards/qemu_bifur_1x16.yaml", "opensfi:wire", "qemu_q35"),
      ("upcic/boards/qemu_bifur_2x8.yaml", "opensfi:wire", "qemu_q35"),
      ("upcic/boards/ocp_dcmhs_2s_ref.yaml", "opensfi:wire", "generic_x86_2s"),
      ("upcic/boards/ocp_dcmhs_2s_ref.yaml", "opensfi:doc", "generic_x86_2s"),
  ]
  for yaml_rel, target_id, model in jobs:
    res = run_cmd([
        str(UPCIC_BIN), "compile",
        "-i", str(ROOT / yaml_rel),
        "-t", target_id,
        "-m", model,
        "-o", str(POLICIES_DIR),
    ])
    if res.returncode != 0:
      raise click.ClickException(res.stdout)
    for line in res.stdout.splitlines():
      click.echo(f"  {line}")

  if DEMO_ED25519_KEY.exists():
    sign_jobs: list[tuple[str, str, Path, int, int]] = [
        ("qemu-q35-alt-policy", "qemu-q35-alt-policy.upci.sbin", DEMO_ED25519_KEY, 1, 1),
        ("qemu-q35-alt-policy", "qemu-q35-alt-policy.rollback0.upci.sbin", DEMO_ED25519_KEY, 1, 0),
        ("qemu-q35-reset-reconfig", "qemu-q35-reset-reconfig.upci.sbin", DEMO_ED25519_KEY, 1, 2),
        ("qemu-sbsa-alt-policy", "qemu-sbsa-alt-policy.upci.sbin", DEMO_ED25519_KEY, 1, 1),
        ("qemu-sbsa-alt-policy", "qemu-sbsa-alt-policy.rollback0.upci.sbin", DEMO_ED25519_KEY, 1, 0),
        ("qemu-bifur-1x16", "qemu-bifur-1x16.upci.sbin", DEMO_ED25519_KEY, 1, 1),
    ]
    if DEMO_ED25519_KEY_K2.exists():
      sign_jobs += [
          ("qemu-bifur-2x8", "qemu-bifur-2x8.upci.sbin", DEMO_ED25519_KEY_K2, 2, 2),
          ("qemu-q35-alt-policy", "qemu-q35-alt-policy.k2.rb2.upci.sbin", DEMO_ED25519_KEY_K2, 2, 2),
      ]
    if DEMO_ED25519_KEY_K3_REV.exists():
      sign_jobs.append(
          ("qemu-q35-alt-policy", "qemu-q35-alt-policy.k3rev.upci.sbin", DEMO_ED25519_KEY_K3_REV, 3, 3)
      )
    for name, out_name, key_file, key_id, rb in sign_jobs:
      src_bin = POLICIES_DIR / f"{name}.upci.bin"
      dst_sbin = POLICIES_DIR / out_name
      res = run_cmd([
          str(UPCIC_BIN), "sign",
          "-i", str(src_bin),
          "-k", str(key_file),
          "-o", str(dst_sbin),
          "--key-id", str(key_id),
          "--rollback", str(rb),
      ])
      if res.returncode != 0:
        raise click.ClickException(res.stdout)
      for line in res.stdout.splitlines():
        click.echo(f"  {line}")


def do_build_cortex_m7() -> None:
  if not shutil.which("arm-none-eabi-gcc"):
    raise click.ClickException("arm-none-eabi-gcc not found; cannot build cortex-m7 MC firmware")
  click.echo("[build] cortex-m7 (32-bit ARMv7E-M bare-metal co-processor VAL)")
  res = run_cmd(["make", "-C", str(ROOT / "libopensfi/vals/cortex_m7_mc")], stream=True)
  if res.returncode != 0:
    raise click.ClickException("cortex-m7 MC build failed")


def do_build_libopensfi(jobs: int) -> None:
  click.echo(f"[build] libopensfi (x86_64 + aarch64, jobs={jobs})")
  cmds = [
      ["cmake", "-S", str(ROOT / "libopensfi"), "-B", str(ROOT / "libopensfi/build"),
       "-DCMAKE_BUILD_TYPE=Release"],
      ["cmake", "--build", str(ROOT / "libopensfi/build"), f"-j{jobs}"],
      ["cmake", "-S", str(ROOT / "libopensfi"), "-B", str(ROOT / "libopensfi/build-aarch64"),
       "-DCMAKE_SYSTEM_NAME=Generic", "-DCMAKE_C_COMPILER=aarch64-linux-gnu-gcc",
       "-DCMAKE_C_COMPILER_WORKS=ON", "-DOPENSFI_BUILD_TESTS=OFF", "-DCMAKE_BUILD_TYPE=Release"],
      ["cmake", "--build", str(ROOT / "libopensfi/build-aarch64"), f"-j{jobs}"],
  ]
  for cmd in cmds:
    res = run_cmd(cmd)
    if res.returncode != 0:
      raise click.ClickException(res.stdout)


REPO_SYMLINKS: dict[str, tuple[tuple[str, str], ...]] = {
    "tf-a": (
        ("plat/qemu/qemu_sbsa/opensfi", "../../../../../libopensfi"),
        ("plat/qemu/qemu_sbsa/opensfi_policies", "../../../../../build/policies"),
        ("plat/qemu/qemu_sbsa/sbsa_opensfi.c", "../../../../../host-fw/tfa/qemu_sbsa/sbsa_opensfi.c"),
    ),
    "u-boot": (
        ("board/emulation/qemu-sbsa/opensfi_core", "../../../../../libopensfi"),
        ("board/emulation/qemu-sbsa/opensfi_uboot.c", "../../../../../host-fw/u-boot/qemu_sbsa/opensfi_uboot.c"),
    ),
    "coreboot": (
        ("src/mainboard/emulation/qemu-q35/opensfi_cb", "../../../../../../host-fw/coreboot/opensfi"),
        ("src/mainboard/emulation/qemu-q35/opensfi_core", "../../../../../../libopensfi"),
        ("src/mainboard/emulation/qemu-q35/opensfi_policies", "../../../../../../build/policies"),
    ),
}


def ensure_repo_symlinks(repo_name: str) -> None:
  """Create relative integration symlinks required inside an upstream tree."""
  repo_dir = ROOT / "third_party" / repo_name
  if not repo_dir.exists():
    return
  for rel_link, target in REPO_SYMLINKS.get(repo_name, ()):
    link_path = repo_dir / rel_link
    if link_path.is_symlink():
      if os.readlink(link_path) == target:
        continue
      link_path.unlink()
    elif link_path.exists():
      raise click.ClickException(
          f"Expected symlink at {link_path.relative_to(ROOT)}, found existing path"
      )
    link_path.parent.mkdir(parents=True, exist_ok=True)
    link_path.symlink_to(target)


def do_build_sbsa(jobs: int) -> None:
  ensure_repo_symlinks("tf-a")
  click.echo(f"[build] sbsa (TF-A BL2 + EDK2 SbsaQemu, jobs={jobs})")
  script = f"""
set -euo pipefail
make -C "{ROOT}/third_party/tf-a" -j{jobs} \
  CROSS_COMPILE=aarch64-linux-gnu- PLAT=qemu_sbsa TRANSFER_LIST=1 DEBUG=1 LOG_LEVEL=40 all fip
mkdir -p "{ROOT}/third_party/edk2-non-osi/Platform/Qemu/Sbsa" "{ROOT}/build/sbsa"
cp "{ROOT}/third_party/tf-a/build/qemu_sbsa/debug/bl1.bin" "{ROOT}/third_party/edk2-non-osi/Platform/Qemu/Sbsa/bl1.bin"
cp "{ROOT}/third_party/tf-a/build/qemu_sbsa/debug/fip.bin" "{ROOT}/third_party/edk2-non-osi/Platform/Qemu/Sbsa/fip.bin"
export WORKSPACE="{ROOT}/build/edk2-ws"
export EDK_TOOLS_PATH="{ROOT}/third_party/edk2/BaseTools"
export GCC_AARCH64_PREFIX=aarch64-linux-gnu-
export PYTHON_COMMAND=python3
export PACKAGES_PATH="{ROOT}/third_party/edk2:{ROOT}/third_party/edk2-platforms:{ROOT}/third_party/edk2-non-osi:{ROOT}/host-fw/edk2"
mkdir -p "${{WORKSPACE}}/Conf"
if [[ ! -x "${{EDK_TOOLS_PATH}}/Source/C/bin/GenFw" ]]; then
  make -C "${{EDK_TOOLS_PATH}}" -j{jobs}
fi
set +u
source "{ROOT}/third_party/edk2/edksetup.sh" BaseTools > /dev/null
set -u
build -n {jobs} -a AARCH64 -t GCC -b DEBUG -p Platform/Qemu/SbsaQemu/SbsaQemu.dsc
cp "${{WORKSPACE}}/Build/SbsaQemu/DEBUG_GCC/FV/SBSA_FLASH0.fd" "{SBSA_FLASH0}"
cp "${{WORKSPACE}}/Build/SbsaQemu/DEBUG_GCC/FV/SBSA_FLASH1.fd" "{SBSA_FLASH1}"
truncate -s 256M "{SBSA_FLASH0}" "{SBSA_FLASH1}"
"""
  res = run_cmd(["bash", "-c", script], stream=True)
  if res.returncode != 0:
    raise click.ClickException("SBSA firmware build failed")


def do_build_uboot(jobs: int) -> None:
  ub_dir = ROOT / "third_party/u-boot"
  out_dir = ROOT / "build/u-boot"
  if not ub_dir.exists():
    raise click.ClickException(f"U-Boot tree missing at {ub_dir}")
  ensure_repo_symlinks("u-boot")
  click.echo(f"[build] uboot-sbsa (U-Boot qemu-arm-sbsa, jobs={jobs})")
  out_dir.mkdir(parents=True, exist_ok=True)
  script = f"""
set -euo pipefail
make -C "{ub_dir}" O="{out_dir}" CROSS_COMPILE=aarch64-linux-gnu- NO_PYTHON=1 qemu-arm-sbsa_defconfig
make -C "{ub_dir}" O="{out_dir}" CROSS_COMPILE=aarch64-linux-gnu- NO_PYTHON=1 -j{jobs} u-boot.bin
cp "{out_dir}/u-boot.bin" "{SBSA_UBOOT_FLASH1}"
truncate -s 256M "{SBSA_UBOOT_FLASH1}"
"""
  res = run_cmd(["bash", "-c", script], stream=True)
  if res.returncode != 0:
    raise click.ClickException("U-Boot SBSA firmware build failed")


def do_build_ovmf(jobs: int) -> None:
  click.echo(f"[build] ovmf (EDK2 OvmfPkgX64, jobs={jobs})")
  script = f"""
set -euo pipefail
export WORKSPACE="{ROOT}/build/edk2-ws"
export EDK_TOOLS_PATH="{ROOT}/third_party/edk2/BaseTools"
export PYTHON_COMMAND=python3
export PACKAGES_PATH="{ROOT}/third_party/edk2:{ROOT}/host-fw/edk2"
mkdir -p "${{WORKSPACE}}/Conf" "{ROOT}/build/ovmf"
if [[ ! -x "${{EDK_TOOLS_PATH}}/Source/C/bin/GenFw" ]]; then
  make -C "${{EDK_TOOLS_PATH}}" -j{jobs}
fi
set +u
source "{ROOT}/third_party/edk2/edksetup.sh" BaseTools > /dev/null
set -u
build -n {jobs} -a X64 -t GCC -b DEBUG -D DEBUG_ON_SERIAL_PORT=TRUE -D TPM2_ENABLE=TRUE -p OvmfPkg/OvmfPkgX64.dsc
cp "${{WORKSPACE}}/Build/OvmfX64/DEBUG_GCC/FV/OVMF_CODE.fd" "{OVMF_CODE}"
"""
  res = run_cmd(["bash", "-c", script], stream=True)
  if res.returncode != 0:
    raise click.ClickException("OVMF firmware build failed")


def do_build_coreboot(jobs: int, with_linux_payload: bool = True) -> None:
  cb_dir = ROOT / "third_party/coreboot"
  ensure_repo_symlinks("coreboot")
  defcfg = cb_dir / "defconfig.opensfi"

  embed_linux = with_linux_payload and has_linux_x86()
  if embed_linux:
    payload_bytes = LINUX_X86_KERNEL.stat().st_size + LINUX_X86_INITRD.stat().st_size
    rom_cfg = "CONFIG_COREBOOT_ROMSIZE_KB_16384=y" if payload_bytes > 6 * 1024 * 1024 else "CONFIG_COREBOOT_ROMSIZE_KB_8192=y"
    defcfg_text = "\n".join([
        "CONFIG_VENDOR_EMULATION=y",
        "CONFIG_BOARD_EMULATION_QEMU_X86_Q35=y",
        rom_cfg,
        "CONFIG_CONSOLE_SERIAL=y",
        "CONFIG_CONSOLE_SERIAL_115200=y",
        "CONFIG_DEFAULT_CONSOLE_LOGLEVEL_7=y",
        "CONFIG_PAYLOAD_LINUX=y",
        'CONFIG_PAYLOAD_FILE="/work/build/buildroot-x86_64/images/bzImage"',
        'CONFIG_LINUX_INITRD="/work/build/buildroot-x86_64/images/rootfs.cpio.gz"',
        'CONFIG_LINUX_COMMAND_LINE="console=ttyS0,115200 opensfi.audit=1 qemu_fw_cfg.ioport=0x510:2"',
        "",
    ])
    payload_desc = f"Linux payload ({fmt_bytes(payload_bytes)})"
  else:
    defcfg_text = "\n".join([
        "CONFIG_VENDOR_EMULATION=y",
        "CONFIG_BOARD_EMULATION_QEMU_X86_Q35=y",
        "CONFIG_CONSOLE_SERIAL=y",
        "CONFIG_CONSOLE_SERIAL_115200=y",
        "CONFIG_DEFAULT_CONSOLE_LOGLEVEL_7=y",
        "CONFIG_PAYLOAD_NONE=y",
        "",
    ])
    payload_desc = "no payload"

  defcfg.write_text(defcfg_text, encoding="utf-8")
  click.echo(f"[build] coreboot (emulation/qemu-q35, {payload_desc}, jobs={jobs})")

  (ROOT / "build/coreboot").mkdir(parents=True, exist_ok=True)
  uid_gid = f"{os.getuid()}:{os.getgid()}"
  res = run_cmd(
      [
          "docker", "run", "--rm",
          "-u", uid_gid,
          "-v", f"{ROOT}:/work",
          "-w", "/work/third_party/coreboot",
          "coreboot/coreboot-sdk:latest",
          "bash", "-c",
          f"cp defconfig.opensfi .config && make olddefconfig && make -j{jobs}",
      ],
      stream=True,
  )
  if res.returncode != 0:
    raise click.ClickException("coreboot build failed")
  shutil.copy2(cb_dir / "build/coreboot.rom", COREBOOT_ROM)


def do_build_buildroot(arch: str, jobs: int) -> None:
  if arch == "x86_64":
    out_dir = ROOT / "build/buildroot-x86_64"
    defconfig = "opensfi_x86_64_defconfig"
  elif arch == "aarch64":
    out_dir = ROOT / "build/buildroot-aarch64"
    defconfig = "opensfi_aarch64_defconfig"
  else:
    raise click.ClickException(f"Unknown Buildroot arch: {arch}")

  br_dir = ROOT / "third_party/buildroot"
  ext_dir = ROOT / "os-verify/buildroot-external"
  dl_dir = ROOT / "build/buildroot-dl"
  if not br_dir.exists():
    raise click.ClickException(f"Buildroot tree missing at {br_dir}")

  click.echo(f"[build] Buildroot Linux guest ({arch}, defconfig={defconfig}, jobs={jobs})")
  base_args = [
      "make", "-C", str(br_dir),
      f"O={out_dir}",
      f"BR2_EXTERNAL={ext_dir}",
      f"BR2_DL_DIR={dl_dir}",
  ]
  for cmd in (base_args + [defconfig], base_args + [f"BR2_JLEVEL={jobs}"]):
    res = run_cmd(cmd, stream=True)
    if res.returncode != 0:
      raise click.ClickException(f"Buildroot build failed for {arch}")


# ---------------------------------------------------------------------------
# Verification Helpers
# ---------------------------------------------------------------------------

@dataclass
class CheckResult:
  check_id: str
  suite: str
  passed: bool
  duration_s: float
  summary: str
  errors: list[str]
  log_path: Path | None = None


def check_patterns(
    name: str,
    text: str,
    must_contain: Iterable[str],
    must_not_contain: Iterable[str] = (),
) -> list[str]:
  errors: list[str] = []
  for pat in must_contain:
    if pat not in text:
      errors.append(f"[{name}] missing: {pat!r}")
  for pat in must_not_contain:
    if pat in text:
      errors.append(f"[{name}] forbidden match: {pat!r}")
  return errors


def check_regexes(name: str, text: str, patterns: Iterable[tuple[str, str]]) -> list[str]:
  errors: list[str] = []
  for desc, pat in patterns:
    if not re.search(pat, text, re.MULTILINE):
      errors.append(f"[{name}] missing {desc} (pattern: {pat})")
  return errors


def check_freestanding_archive(archive: Path, nm_tool: str = "nm") -> list[str]:
  errors: list[str] = []
  forbidden = {"memcpy", "memset", "memmove", "strlen", "strncpy", "printf", "malloc", "free"}
  res = run_cmd([nm_tool, "-u", str(archive)])
  if res.returncode != 0:
    return [f"[nm] failed on {archive.relative_to(ROOT)}: {res.stdout.strip()}"]
  for line in res.stdout.splitlines():
    parts = line.split()
    if len(parts) >= 2 and parts[0] == "U" and parts[1] in forbidden:
      errors.append(f"[freestanding] undefined libc symbol {parts[1]} in {archive.name}")
  return errors


def verify_freestanding_archives() -> list[str]:
  errors: list[str] = []
  checks = [
      (ROOT / "libopensfi/build/libopensfi_common.a", "nm"),
      (ROOT / "libopensfi/build/libopensfi_qemu_q35_val.a", "nm"),
      (ROOT / "libopensfi/build-aarch64/libopensfi_common.a", "aarch64-linux-gnu-nm"),
      (ROOT / "libopensfi/build-aarch64/libopensfi_qemu_sbsa_val.a", "aarch64-linux-gnu-nm"),
  ]
  for archive, nm_tool in checks:
    errors.extend(check_freestanding_archive(archive, nm_tool))
  return errors


def extract_os_summary(log_text: str) -> str:
  parts: list[str] = []
  m = re.search(r"\[OS-AUDIT\] kernel=(\S+) arch=(\S+) cpus=(\d+)", log_text)
  if m:
    parts.append(f"linux={m.group(1)}({m.group(2)},{m.group(3)}c)")
  m = re.search(
      r"\[OS-AUDIT\] smbios\.type17:.*size=([^=]+?)\s+speed=([^=]+?)\s+mfg=OCP-openSFI\s+part=(\S+)",
      log_text,
  )
  if m:
    parts.append(f"dmi17={m.group(1).strip()}/{m.group(2).strip()}/{m.group(3)}")
  t9 = len(re.findall(r"\[OS-AUDIT\] smbios\.type9:", log_text))
  if t9:
    parts.append(f"t9={t9}")
  m = re.search(r"\[OS-AUDIT\] acpi\.cedt: present=(\d+)", log_text)
  if m:
    parts.append(f"cedt={m.group(1)}")
  return " ".join(parts)


def verify_unit_suite() -> list[CheckResult]:
  results: list[CheckResult] = []

  t0 = time.monotonic()
  res = run_cmd([str(PYTEST_BIN), "-q", "upcic"])
  dt = time.monotonic() - t0
  tail = res.stdout.splitlines()[-1] if res.stdout.splitlines() else ""
  results.append(CheckResult(
      check_id="unit.upcic",
      suite="unit",
      passed=(res.returncode == 0),
      duration_s=dt,
      summary=tail,
      errors=[] if res.returncode == 0 else [res.stdout.strip()],
  ))

  t0 = time.monotonic()
  res = run_cmd(["ctest", "--test-dir", "libopensfi/build", "--output-on-failure"])
  fs_errs = verify_freestanding_archives()
  dt = time.monotonic() - t0
  errs = ([] if res.returncode == 0 else [res.stdout.strip()]) + fs_errs
  results.append(CheckResult(
      check_id="unit.libopensfi",
      suite="unit",
      passed=(len(errs) == 0),
      duration_s=dt,
      summary="3/3 CTest suites (core+Ed25519 + 16-test CTS Q35/SBSA), 0 libc imports",
      errors=errs,
  ))
  return results


def verify_plugin_suite() -> list[CheckResult]:
  t0 = time.monotonic()
  errs: list[str] = []
  gen_dir = ROOT / "build/external-plugin-gen"
  val_build = ROOT / "build/external-plugin-val"
  val_src = ROOT / "examples/external-plugin/val_southbound_example"
  gen_dir.mkdir(parents=True, exist_ok=True)

  res = run_cmd([
      str(UPCIC_BIN), "compile",
      "-i", str(ROOT / "upcic/boards/ocp_dcmhs_2s_ref.yaml"),
      "-t", "example:southbound-c",
      "-m", "generic_x86_2s",
      "-o", str(gen_dir),
  ])
  if res.returncode != 0:
    errs.append(f"[plugin.codegen] {res.stdout.strip()}")
  elif not (gen_dir / "SouthboundBoardCfg_ocp_dcmhs_2s_ref.h").exists():
    errs.append("[plugin.codegen] missing generated SouthboundBoardCfg_ocp_dcmhs_2s_ref.h")

  if not errs:
    for step in (
        ["cmake", "-S", str(val_src), "-B", str(val_build),
         f"-DOPENSFI_ROOT={ROOT}", "-DCMAKE_BUILD_TYPE=Release"],
        ["cmake", "--build", str(val_build), f"-j{os.cpu_count() or 4}"],
        ["ctest", "--test-dir", str(val_build), "--output-on-failure"],
    ):
      r = run_cmd(step)
      if r.returncode != 0:
        errs.append(f"[plugin.val] {' '.join(step)} failed:\n{r.stdout.strip()}")
        break

  if not errs:
    errs.extend(check_freestanding_archive(val_build / "libopensfi_example_val.a", "nm"))

  return [CheckResult(
      check_id="plugin.external-sdk",
      suite="plugin",
      passed=(len(errs) == 0),
      duration_s=time.monotonic() - t0,
      summary="example:southbound-c codegen + external southbound VAL 16/16 CTS, 0 libc",
      errors=errs,
  )]


def _verify_arm64_sbsa_target(
    target: str,
    prefix: str,
    log_dir: Path,
    use_os: bool,
    scenario_filter: str,
) -> list[CheckResult]:
  results: list[CheckResult] = []
  default_scens = ["baseline", "dynamic", "degraded", "rollback", "numa"] if target == "sbsa" else ["baseline", "dynamic", "degraded", "rollback"]
  scenarios = default_scens if scenario_filter == "all" else [scenario_filter]

  for scen in scenarios:
    if scen not in default_scens:
      continue
    log_map = {
        "baseline": log_dir / "scen_a_baseline.log",
        "dynamic": log_dir / "scen_b_dynamic.log",
        "degraded": log_dir / "scen_c_degraded.log",
        "rollback": log_dir / "scen_d_rollback.log",
        "numa": log_dir / "scen_e_numa.log",
    }
    log_path = log_map[scen]
    policy = resolve_policy_blob(target, scen, None)
    cmd = build_qemu_command(target, scen, policy, use_os=use_os, interactive=False, log_path=log_path)
    timeout_s = 60 if use_os else 18
    log_text, rc, dt = run_qemu_capture(cmd, log_path, timeout_s=timeout_s)

    ram_mib = "1024 MiB" if scen == "numa" else "2048 MiB"
    common_must = [
        f"[openSFI-BL2] Pre-AP handoff staged: CPUs=4 RAM=0x10000000000 ({ram_mib})",
        "PRE-COMPLETED in PEP/TF-A (skipped)",
        f"{prefix} Ready ACPI Table (0x0004): sig='MCFG' len=60",
        f"{prefix} Ready ACPI Table (0x0004): sig='CEDT' len=68",
        "ExecutePostSiliconInitOp(SMM_LOCK): status=0x0",
        "ExecutePostSiliconInitOp(END_OF_POST): status=0x0",
    ]
    if target == "sbsa":
      common_must += [
          "Transfer list version is valid for all operations",
          "[openSFI-PEI] Ingested Pre-AP Firmware Handoff Transfer List",
          "[openSFI-DXE] Published ready SMBIOS Type 17 record",
          "[openSFI-DXE] Installed ready ACPI Table 'CEDT'",
          "[openSFI-DXE] Synthesized SMBIOS Type 9 from 0x1007",
      ]
    else:
      common_must += [
          "HostFW=U-Boot  Target=qemu-sbsa-arm64  Sig=0x4a0fb10b",
          "[openSFI-UBoot] Installed ready ACPI Table 'CEDT' (68 B)",
          "[openSFI-UBoot] Installed ready SMBIOS Type 17 record",
          "[openSFI-UBoot] Synthesized SMBIOS Type 9 from 0x1007",
      ]

    if scen == "baseline":
      must = common_must + [
          f"{prefix} UPCI Provenance: source=STATIC_FALLBACK board=qemu-sbsa-server",
          "auth=UNSIGNED",
      ]
      os_checks = [
          ("Linux aarch64 boot", r"\[OS-AUDIT\] kernel=\S+ arch=aarch64 cpus=4"),
          ("SMBIOS Type 17", r"\[OS-AUDIT\] smbios\.type17:.*size=(?:2 GiB|2048 MB).*speed=4800 MT/s.*mfg=OCP-openSFI.*part=qemu-sbsa-server"),
          ("SMBIOS Type 9 accel", r"\[OS-AUDIT\] smbios\.type9: desig=SBSA_ACCEL_X16 usage=Available"),
          ("ACPI MCFG table", r"\[OS-AUDIT\] acpi\.mcfg: present=1 .*ecam_base=0x0*f0000000"),
          ("ACPI CEDT table", r"\[OS-AUDIT\] acpi\.cedt: present=1 len=68 oem=OCPSFI"),
          ("ACPI dynamic SFIPCIE SSDT", r"\[OS-AUDIT\] acpi\.ssdt\.sfipcie: present=1 .*oem=OCPSFI"),
          ("ACPI OSFI provenance device", r"\[OS-AUDIT\] acpi\.osfi: present=1 path=\\_SB_\.OSFI status=15"),
          ("Zero Linux ACPI errors", r"\[OS-AUDIT\] acpi\.errors=0"),
          ("OS audit completion", r"\[OS-AUDIT\] COMPLETE"),
      ]
      base_sum = "STATIC_FALLBACK, 0 SMCs"
    elif scen == "dynamic":
      must = common_must + [
          f"{prefix} UPCI Provenance: source=DYNAMIC_WIRE board=qemu-sbsa-alt-policy",
          "auth=ED25519",
          "SBSA_CXL_ACCEL_ALT",
          "SBSA_NVME_DISABLED",
      ]
      os_checks = [
          ("Linux aarch64 boot", r"\[OS-AUDIT\] kernel=\S+ arch=aarch64 cpus=4"),
          ("SMBIOS Type 17 signed alt", r"\[OS-AUDIT\] smbios\.type17:.*size=(?:2 GiB|2048 MB).*speed=5600 MT/s.*mfg=OCP-openSFI.*part=qemu-sbsa-alt-policy"),
          ("SMBIOS Type 9 CXL slot", r"\[OS-AUDIT\] smbios\.type9: desig=SBSA_CXL_ACCEL_ALT usage=Available"),
          ("SMBIOS Type 9 disabled slot", r"\[OS-AUDIT\] smbios\.type9: desig=SBSA_NVME_DISABLED usage=Unavailable"),
          ("ACPI MCFG table", r"\[OS-AUDIT\] acpi\.mcfg: present=1 .*ecam_base=0x0*f0000000"),
          ("ACPI CEDT table", r"\[OS-AUDIT\] acpi\.cedt: present=1 len=68 oem=OCPSFI"),
          ("ACPI dynamic SFIPCIE SSDT", r"\[OS-AUDIT\] acpi\.ssdt\.sfipcie: present=1 .*oem=OCPSFI"),
          ("ACPI dynamic SFIPERIP SSDT", r"\[OS-AUDIT\] acpi\.ssdt\.sfiperip: present=1 .*oem=OCPSFI"),
          ("ACPI OSFI provenance device", r"\[OS-AUDIT\] acpi\.osfi: present=1 path=\\_SB_\.OSFI status=15"),
          ("ACPI board peripherals+GPIO+Tier1", r"\[OS-AUDIT\] acpi\.periph\.summary: periphs=3 gpio=1 vext=1"),
          ("Zero Linux ACPI errors", r"\[OS-AUDIT\] acpi\.errors=0"),
          ("OS audit completion", r"\[OS-AUDIT\] COMPLETE"),
      ]
      base_sum = "DYNAMIC_WIRE(Ed25519), 0 SMCs"
    elif scen == "rollback":
      must = common_must + [
          f"{prefix} UPCI Provenance: source=DEGRADED_FALLBACK board=qemu-sbsa-server",
          "auth=UNSIGNED",
          "reject=ROLLBACK",
      ]
      os_checks = [
          ("Linux aarch64 boot", r"\[OS-AUDIT\] kernel=\S+ arch=aarch64 cpus=4"),
          ("SMBIOS Type 17 rollback fallback", r"\[OS-AUDIT\] smbios\.type17:.*size=(?:2 GiB|2048 MB).*speed=4800 MT/s.*mfg=OCP-openSFI.*part=qemu-sbsa-server"),
          ("OS audit completion", r"\[OS-AUDIT\] COMPLETE"),
      ]
      base_sum = "DEGRADED_FALLBACK(rollback=0 rejected), 0 SMCs"
    elif scen == "numa":
      must = common_must + [
          f"{prefix} UPCI Provenance: source=STATIC_FALLBACK board=qemu-sbsa-server",
          f"{prefix} NUMA Affinity: domain=0",
          f"{prefix} NUMA Affinity: domain=1",
      ]
      os_checks = [
          ("Linux aarch64 boot", r"\[OS-AUDIT\] kernel=\S+ arch=aarch64 cpus=4"),
          ("Linux 2-node NUMA", r"\[OS-AUDIT\] numa\.nodes=2 node0\(cpus=0-1\) node1\(cpus=2-3\)"),
          ("ACPI CEDT table", r"\[OS-AUDIT\] acpi\.cedt: present=1 len=68 oem=OCPSFI"),
          ("ACPI dynamic SFIPCIE SSDT", r"\[OS-AUDIT\] acpi\.ssdt\.sfipcie: present=1 .*oem=OCPSFI"),
          ("ACPI OSFI provenance device", r"\[OS-AUDIT\] acpi\.osfi: present=1 path=\\_SB_\.OSFI status=15"),
          ("Zero Linux ACPI errors", r"\[OS-AUDIT\] acpi\.errors=0"),
          ("OS audit completion", r"\[OS-AUDIT\] COMPLETE"),
      ]
      base_sum = "2-node NUMA (0x1008 -> Linux), 0 SMCs"
    else:  # degraded
      must = common_must + [
          f"{prefix} UPCI Provenance: source=DEGRADED_FALLBACK board=qemu-sbsa-server",
          "auth=UNSIGNED",
      ]
      os_checks = [
          ("Linux aarch64 boot", r"\[OS-AUDIT\] kernel=\S+ arch=aarch64 cpus=4"),
          ("SMBIOS Type 17 fallback", r"\[OS-AUDIT\] smbios\.type17:.*size=(?:2 GiB|2048 MB).*speed=4800 MT/s.*mfg=OCP-openSFI.*part=qemu-sbsa-server"),
          ("SMBIOS Type 9 fallback", r"\[OS-AUDIT\] smbios\.type9: desig=SBSA_ACCEL_X16 usage=Available"),
          ("ACPI CEDT table", r"\[OS-AUDIT\] acpi\.cedt: present=1 len=68 oem=OCPSFI"),
          ("ACPI dynamic SFIPCIE SSDT", r"\[OS-AUDIT\] acpi\.ssdt\.sfipcie: present=1 .*oem=OCPSFI"),
          ("ACPI OSFI provenance device", r"\[OS-AUDIT\] acpi\.osfi: present=1 path=\\_SB_\.OSFI status=15"),
          ("Zero Linux ACPI errors", r"\[OS-AUDIT\] acpi\.errors=0"),
          ("OS audit completion", r"\[OS-AUDIT\] COMPLETE"),
      ]
      base_sum = "DEGRADED_FALLBACK(bad sig), 0 SMCs"

    errs = check_patterns(
        f"{target}.{scen}",
        log_text,
        must_contain=must,
        must_not_contain=["Legacy SiP SMC invoked", "Invalid TPM event log"],
    )
    if use_os:
      errs += check_regexes(f"{target}.{scen}-os", log_text, os_checks)
      if rc is None:
        errs.append(f"[{target}.{scen}-os] timed out before clean poweroff")

    os_sum = extract_os_summary(log_text) if use_os else ""
    summary = f"{base_sum}; {os_sum}" if os_sum else base_sum
    results.append(CheckResult(
        check_id=f"{target}.{scen}",
        suite=target,
        passed=(len(errs) == 0),
        duration_s=dt,
        summary=summary,
        errors=errs,
        log_path=log_path,
    ))
  return results


def verify_sbsa_suite(use_os: bool, scenario_filter: str) -> list[CheckResult]:
  return _verify_arm64_sbsa_target(
      "sbsa", "[openSFI-DXE]", ROOT / "build/sbsa", use_os, scenario_filter
  )


def verify_uboot_sbsa_suite(use_os: bool, scenario_filter: str) -> list[CheckResult]:
  return _verify_arm64_sbsa_target(
      "uboot-sbsa", "[openSFI-UBoot]", ROOT / "build/u-boot", use_os, scenario_filter
  )


def verify_ovmf_suite(use_os: bool, scenario_filter: str) -> list[CheckResult]:
  results: list[CheckResult] = []
  all_scens = ["baseline", "dynamic", "degraded", "rollback", "reset", "i440fx"]
  scenarios = all_scens if scenario_filter == "all" else [scenario_filter]

  for scen in scenarios:
    if scen not in all_scens:
      continue
    scen_os = use_os and (scen != "i440fx")
    log_map = {
        "baseline": ROOT / "build/ovmf/scen_a_baseline.log",
        "dynamic": ROOT / "build/ovmf/scen_b_dynamic.log",
        "degraded": ROOT / "build/ovmf/scen_c_degraded.log",
        "i440fx": ROOT / "build/ovmf/scen_d_i440fx.log",
        "rollback": ROOT / "build/ovmf/scen_e_rollback.log",
        "reset": ROOT / "build/ovmf/scen_f_reset.log",
    }
    log_path = log_map[scen]
    policy = resolve_policy_blob("ovmf", scen, None)
    cmd = build_qemu_command("ovmf", scen, policy, use_os=scen_os, interactive=False, log_path=log_path)
    timeout_s = 40 if (scen == "reset" and scen_os) else 30 if scen_os else 12
    log_text, rc, dt = run_qemu_capture(cmd, log_path, timeout_s=timeout_s)

    if scen == "baseline":
      errs = check_patterns(
          "ovmf.baseline",
          log_text,
          [
              "[openSFI-DXE] UPCI Provenance: source=STATIC_FALLBACK board=qemu-q35-baseline",
              "auth=UNSIGNED",
              "ecam=0xE0000000",
              "SLOT_1_PRIMARY_X8",
              "SLOT_2_NVME_X4",
              "[openSFI-DXE] Ready ACPI Table (0x0004): sig='MCFG' len=60 rev=1 oem='OCPSFI' checksum=VALID",
              "[openSFI-DXE] Published ready SMBIOS Type 17 record",
              "[openSFI-DXE] Synthesized SMBIOS Type 9 from 0x1007",
              "[openSFI-DXE] PCIe HW Cross-Check Summary: verified=2 mismatch=0 skipped=0",
              "[openSFI-DXE] EndOfDxe -> ExecutePostSiliconInitOp(SMM_LOCK): status=0x0",
              "[openSFI-DXE] ReadyToBoot -> ExecutePostSiliconInitOp(END_OF_POST): status=0x0",
          ],
      )
      if scen_os:
        errs += check_regexes(
            "ovmf.baseline-os",
            log_text,
            [
                ("Linux x86_64 boot", r"\[OS-AUDIT\] kernel=\S+ arch=x86_64 cpus=4"),
                ("SMBIOS Type 17", r"\[OS-AUDIT\] smbios\.type17:.*size=(?:2 GiB|2048 MB).*speed=4800 MT/s.*mfg=OCP-openSFI.*part=qemu-q35-baseline"),
                ("SMBIOS Type 9 slot1", r"\[OS-AUDIT\] smbios\.type9: desig=SLOT_1_PRIMARY_X8 usage=Available"),
                ("SMBIOS Type 9 slot2", r"\[OS-AUDIT\] smbios\.type9: desig=SLOT_2_NVME_X4 usage=Available"),
                ("ACPI MCFG table", r"\[OS-AUDIT\] acpi\.mcfg: present=1 .*ecam_base=0x0*e0000000"),
                ("ACPI CEDT absent", r"\[OS-AUDIT\] acpi\.cedt: present=0"),
                ("PCIe RP0 enabled", r"\[OS-AUDIT\] pcie\.port: bdf=0000:00:03\.0 .*PresDet\+.*HPIrq\+"),
                ("PCIe RP1 enabled", r"\[OS-AUDIT\] pcie\.port: bdf=0000:00:04\.0 .*PresDet\+.*HPIrq\+"),
                ("OS audit completion", r"\[OS-AUDIT\] COMPLETE"),
            ],
        )
        if rc is None:
          errs.append("[ovmf.baseline-os] timed out before clean poweroff")
      base_sum = "STATIC_FALLBACK, PCIe=2/2"

    elif scen == "dynamic":
      errs = check_patterns(
          "ovmf.dynamic",
          log_text,
          [
              "[openSFI-DXE] UPCI Provenance: source=DYNAMIC_WIRE board=qemu-q35-alt-policy",
              "auth=ED25519",
              "tier=TIER1_HYBRID",
              "[openSFI-DXE] Vendor Extension (0x2000): vendor_id=0x8086",
              "SLOT_1_CXL_ACCEL",
              "[CXL]",
              "SLOT_2_DISABLED",
              "[openSFI-DXE] Installed ready ACPI Table 'CEDT'",
              "SLTCTL_PCC=1(en=0) SLTCTL_HPIE=0(hp=0) [VERIFIED]",
              "[openSFI-DXE] PCIe HW Cross-Check Summary: verified=2 mismatch=0 skipped=0",
          ],
      )
      if scen_os:
        errs += check_regexes(
            "ovmf.dynamic-os",
            log_text,
            [
                ("Linux x86_64 boot", r"\[OS-AUDIT\] kernel=\S+ arch=x86_64 cpus=4"),
                ("SMBIOS Type 17 alt policy", r"\[OS-AUDIT\] smbios\.type17:.*size=(?:2 GiB|2048 MB).*speed=5600 MT/s.*mfg=OCP-openSFI.*part=qemu-q35-alt-policy"),
                ("SMBIOS Type 9 CXL slot", r"\[OS-AUDIT\] smbios\.type9: desig=SLOT_1_CXL_ACCEL usage=Available"),
                ("SMBIOS Type 9 disabled slot", r"\[OS-AUDIT\] smbios\.type9: desig=SLOT_2_DISABLED usage=Unavailable"),
                ("ACPI MCFG table", r"\[OS-AUDIT\] acpi\.mcfg: present=1 .*ecam_base=0x0*e0000000"),
                ("ACPI CEDT table", r"\[OS-AUDIT\] acpi\.cedt: present=1 len=68 oem=OCPSFI"),
                ("ACPI dynamic SFIPCIE SSDT", r"\[OS-AUDIT\] acpi\.ssdt\.sfipcie: present=1 .*oem=OCPSFI"),
                ("ACPI dynamic SFIPERIP SSDT", r"\[OS-AUDIT\] acpi\.ssdt\.sfiperip: present=1 .*oem=OCPSFI"),
                ("ACPI OSFI provenance device", r"\[OS-AUDIT\] acpi\.osfi: present=1 path=\\_SB_\.OSFI status=15"),
                ("ACPI board peripherals+GPIO+Tier1", r"\[OS-AUDIT\] acpi\.periph\.summary: periphs=3 gpio=1 vext=1"),
                ("Zero Linux ACPI errors", r"\[OS-AUDIT\] acpi\.errors=0"),
                ("PCIe RP0 enabled", r"\[OS-AUDIT\] pcie\.port: bdf=0000:00:03\.0 .*PresDet\+.*HPIrq\+"),
                ("PCIe RP1 disabled slot", r"\[OS-AUDIT\] pcie\.port: bdf=0000:00:04\.0 .*PresDet-.*HPIrq-"),
                ("OS audit completion", r"\[OS-AUDIT\] COMPLETE"),
            ],
        )
        if rc is None:
          errs.append("[ovmf.dynamic-os] timed out before clean poweroff")
      base_sum = "DYNAMIC_WIRE(Ed25519,Tier1), PCIe=2/2"

    elif scen == "rollback":
      errs = check_patterns(
          "ovmf.rollback",
          log_text,
          [
              "[openSFI-DXE] UPCI Provenance: source=DEGRADED_FALLBACK board=qemu-q35-baseline",
              "auth=UNSIGNED",
              "reject=ROLLBACK",
              "[openSFI-DXE] PCIe HW Cross-Check Summary: verified=2 mismatch=0 skipped=0",
          ],
      )
      if scen_os:
        errs += check_regexes(
            "ovmf.rollback-os",
            log_text,
            [
                ("SMBIOS Type 17 rollback fallback", r"\[OS-AUDIT\] smbios\.type17:.*size=(?:2 GiB|2048 MB).*speed=4800 MT/s.*mfg=OCP-openSFI.*part=qemu-q35-baseline"),
                ("ACPI CEDT absent", r"\[OS-AUDIT\] acpi\.cedt: present=0"),
                ("OS audit completion", r"\[OS-AUDIT\] COMPLETE"),
            ],
        )
        if rc is None:
          errs.append("[ovmf.rollback-os] timed out before clean poweroff")
      base_sum = "DEGRADED_FALLBACK(rollback=0 rejected), PCIe=2/2"

    elif scen == "reset":
      errs = check_patterns(
          "ovmf.reset",
          log_text,
          [
              "[openSFI-PEI] Stage 2 requested warm reset (SFI_STATUS_RESET_REQUIRED); issuing platform reset",
              "[openSFI-DXE] Log[1]: qemu-q35-val: reset convergence complete (pass=2)",
              "[openSFI-DXE] UPCI Provenance: source=DYNAMIC_WIRE board=qemu-q35-reset-reconfig",
              "auth=ED25519",
              "tier=TIER1_HYBRID",
              "[openSFI-DXE] Vendor Extension (0x2000): vendor_id=0x8086",
              "[openSFI-DXE] Installed ready ACPI Table 'CEDT'",
              "[openSFI-DXE] PCIe HW Cross-Check Summary: verified=2 mismatch=0 skipped=0",
          ],
      )
      if scen_os:
        errs += check_regexes(
            "ovmf.reset-os",
            log_text,
            [
                ("Linux x86_64 boot", r"\[OS-AUDIT\] kernel=\S+ arch=x86_64 cpus=4"),
                ("SMBIOS Type 17 post-reset", r"\[OS-AUDIT\] smbios\.type17:.*size=(?:2 GiB|2048 MB).*speed=6400 MT/s.*mfg=OCP-openSFI.*part=qemu-q35-reset-reconfig"),
                ("SMBIOS Type 9 slot1", r"\[OS-AUDIT\] smbios\.type9: desig=SLOT_1_RESET_RECFG usage=Available"),
                ("SMBIOS Type 9 slot2", r"\[OS-AUDIT\] smbios\.type9: desig=SLOT_2_POST_RESET usage=Available"),
                ("ACPI CEDT table", r"\[OS-AUDIT\] acpi\.cedt: present=1 len=68 oem=OCPSFI"),
                ("OS audit completion", r"\[OS-AUDIT\] COMPLETE"),
            ],
        )
        if rc is None:
          errs.append("[ovmf.reset-os] timed out before clean poweroff")
      base_sum = "2-pass WARM_RESET converged (Ed25519,Tier1)"

    elif scen == "degraded":
      errs = check_patterns(
          "ovmf.degraded",
          log_text,
          [
              "[openSFI-DXE] UPCI Provenance: source=DEGRADED_FALLBACK board=qemu-q35-baseline",
              "auth=UNSIGNED",
              "[openSFI-DXE] PCIe HW Cross-Check Summary: verified=2 mismatch=0 skipped=0",
          ],
      )
      if scen_os:
        errs += check_regexes(
            "ovmf.degraded-os",
            log_text,
            [
                ("SMBIOS Type 17 fallback", r"\[OS-AUDIT\] smbios\.type17:.*size=(?:2 GiB|2048 MB).*speed=4800 MT/s.*mfg=OCP-openSFI.*part=qemu-q35-baseline"),
                ("SMBIOS Type 9 restored", r"\[OS-AUDIT\] smbios\.type9: desig=SLOT_2_NVME_X4 usage=Available"),
                ("ACPI CEDT absent", r"\[OS-AUDIT\] acpi\.cedt: present=0"),
                ("PCIe RP1 restored", r"\[OS-AUDIT\] pcie\.port: bdf=0000:00:04\.0 .*PresDet\+.*HPIrq\+"),
                ("OS audit completion", r"\[OS-AUDIT\] COMPLETE"),
            ],
        )
        if rc is None:
          errs.append("[ovmf.degraded-os] timed out before clean poweroff")
      base_sum = "DEGRADED_FALLBACK(bad sig), PCIe=2/2"

    else:  # i440fx
      errs = check_patterns(
          "ovmf.i440fx",
          log_text,
          [
              "SFI_STATUS_UNSUPPORTED_SOC (0x8000000000000002",
              "[openSFI-DXE] No openSFI Transfer List HOB present; driver idle",
          ],
      )
      base_sum = "UNSUPPORTED_SOC rejected cleanly"

    os_sum = extract_os_summary(log_text) if scen_os else ""
    summary = f"{base_sum}; {os_sum}" if os_sum else base_sum
    results.append(CheckResult(
        check_id=f"ovmf.{scen}",
        suite="ovmf",
        passed=(len(errs) == 0),
        duration_s=dt,
        summary=summary,
        errors=errs,
        log_path=log_path,
    ))
  return results


def verify_coreboot_suite(use_os: bool, scenario_filter: str) -> list[CheckResult]:
  results: list[CheckResult] = []
  all_scens = ["baseline", "dynamic", "degraded", "rollback", "reset"]
  scenarios = all_scens if scenario_filter == "all" else [scenario_filter]

  for scen in scenarios:
    if scen not in all_scens:
      continue
    log_map = {
        "baseline": ROOT / "build/coreboot/scen_a_baseline.log",
        "dynamic": ROOT / "build/coreboot/scen_b_dynamic.log",
        "degraded": ROOT / "build/coreboot/scen_c_degraded.log",
        "rollback": ROOT / "build/coreboot/scen_d_rollback.log",
        "reset": ROOT / "build/coreboot/scen_e_reset.log",
    }
    log_path = log_map[scen]
    policy = resolve_policy_blob("coreboot", scen, None)
    cmd = build_qemu_command("coreboot", scen, policy, use_os=use_os, interactive=False, log_path=log_path)
    timeout_s = 35 if (scen == "reset" and use_os) else 25 if use_os else 6
    log_text, rc, dt = run_qemu_capture(cmd, log_path, timeout_s=timeout_s)

    if scen == "baseline":
      errs = check_patterns(
          "coreboot.baseline",
          log_text,
          [
              "[openSFI-CB-ROM] Transfer List persisted in CBMEM",
              "HostFW=coreboot",
              "Sig=0x4a0fb10b",
              "[openSFI-CB-RAM] UPCI Provenance: source=STATIC_FALLBACK board=qemu-q35-baseline",
              "auth=UNSIGNED",
              "ecam=0xb0000000",
              "SLOT_1_PRIMARY_X8",
              "SLOT_2_NVME_X4",
              "[openSFI-CB-RAM] Installed ready SMBIOS Type 17 record",
              "[openSFI-CB-RAM] Synthesized SMBIOS Type 9 from 0x1007",
              "[openSFI-CB-RAM] Ready ACPI Table (0x0004): sig='MCFG' len=60 oem='OCPSFI' checksum=VALID",
              "[openSFI-CB-RAM] PCIe HW Cross-Check Summary: verified=2 mismatch=0 skipped=0",
              "[openSFI-CB-RAM] ExecutePostSiliconInitOp(SMM_LOCK): status=0x0",
              "[openSFI-CB-RAM] ExecutePostSiliconInitOp(END_OF_POST): status=0x0",
          ],
      )
      if use_os:
        errs += check_regexes(
            "coreboot.baseline-os",
            log_text,
            [
                ("Linux x86_64 boot", r"\[OS-AUDIT\] kernel=\S+ arch=x86_64 cpus=4"),
                ("SMBIOS Type 17", r"\[OS-AUDIT\] smbios\.type17:.*size=(?:2 GiB|2048 MB).*speed=4800 MT/s.*mfg=OCP-openSFI.*part=qemu-q35-baseline"),
                ("SMBIOS Type 9 slot1", r"\[OS-AUDIT\] smbios\.type9: desig=SLOT_1_PRIMARY_X8 usage=Available"),
                ("SMBIOS Type 9 slot2", r"\[OS-AUDIT\] smbios\.type9: desig=SLOT_2_NVME_X4 usage=Available"),
                ("ACPI MCFG table", r"\[OS-AUDIT\] acpi\.mcfg: present=1 .*ecam_base=0x0*b0000000"),
                ("ACPI CEDT absent", r"\[OS-AUDIT\] acpi\.cedt: present=0"),
                ("PCIe RP0 enabled", r"\[OS-AUDIT\] pcie\.port: bdf=0000:00:03\.0 .*PresDet\+.*HPIrq\+"),
                ("PCIe RP1 enabled", r"\[OS-AUDIT\] pcie\.port: bdf=0000:00:04\.0 .*PresDet\+.*HPIrq\+"),
                ("OS audit completion", r"\[OS-AUDIT\] COMPLETE"),
            ],
        )
        if rc is None:
          errs.append("[coreboot.baseline-os] timed out before clean poweroff")
      base_sum = "STATIC_FALLBACK, CBMEM TL, PCIe=2/2"

    elif scen == "dynamic":
      errs = check_patterns(
          "coreboot.dynamic",
          log_text,
          [
              "[openSFI-CB-RAM] UPCI Provenance: source=DYNAMIC_WIRE board=qemu-q35-alt-policy",
              "auth=ED25519",
              "tier=TIER1_HYBRID",
              "[openSFI-CB-RAM] Vendor Extension (0x2000): vendor_id=0x8086",
              "SLOT_1_CXL_ACCEL",
              "[CXL]",
              "SLOT_2_DISABLED",
              "[openSFI-CB-RAM] Installed ready ACPI Table 'CEDT'",
              "SLTCTL_PCC=1(en=0) SLTCTL_HPIE=0(hp=0) [VERIFIED]",
              "[openSFI-CB-RAM] Installed ready SMBIOS Type 17 record",
              "[openSFI-CB-RAM] PCIe HW Cross-Check Summary: verified=2 mismatch=0 skipped=0",
          ],
      )
      if use_os:
        errs += check_regexes(
            "coreboot.dynamic-os",
            log_text,
            [
                ("Linux x86_64 boot", r"\[OS-AUDIT\] kernel=\S+ arch=x86_64 cpus=4"),
                ("SMBIOS Type 17 alt policy", r"\[OS-AUDIT\] smbios\.type17:.*size=(?:2 GiB|2048 MB).*speed=5600 MT/s.*mfg=OCP-openSFI.*part=qemu-q35-alt-policy"),
                ("SMBIOS Type 9 CXL slot", r"\[OS-AUDIT\] smbios\.type9: desig=SLOT_1_CXL_ACCEL usage=Available"),
                ("SMBIOS Type 9 disabled slot", r"\[OS-AUDIT\] smbios\.type9: desig=SLOT_2_DISABLED usage=Unavailable"),
                ("ACPI MCFG table", r"\[OS-AUDIT\] acpi\.mcfg: present=1 .*ecam_base=0x0*b0000000"),
                ("ACPI CEDT table", r"\[OS-AUDIT\] acpi\.cedt: present=1 len=68 oem=OCPSFI"),
                ("ACPI dynamic SFIPCIE SSDT", r"\[OS-AUDIT\] acpi\.ssdt\.sfipcie: present=1 .*oem=OCPSFI"),
                ("ACPI dynamic SFIPERIP SSDT", r"\[OS-AUDIT\] acpi\.ssdt\.sfiperip: present=1 .*oem=OCPSFI"),
                ("ACPI OSFI provenance device", r"\[OS-AUDIT\] acpi\.osfi: present=1 path=\\_SB_\.OSFI status=15"),
                ("ACPI board peripherals+GPIO+Tier1", r"\[OS-AUDIT\] acpi\.periph\.summary: periphs=3 gpio=1 vext=1"),
                ("Zero Linux ACPI errors", r"\[OS-AUDIT\] acpi\.errors=0"),
                ("PCIe RP0 enabled", r"\[OS-AUDIT\] pcie\.port: bdf=0000:00:03\.0 .*PresDet\+.*HPIrq\+"),
                ("PCIe RP1 disabled slot", r"\[OS-AUDIT\] pcie\.port: bdf=0000:00:04\.0 .*PresDet-.*HPIrq-"),
                ("OS audit completion", r"\[OS-AUDIT\] COMPLETE"),
            ],
        )
        if rc is None:
          errs.append("[coreboot.dynamic-os] timed out before clean poweroff")
      base_sum = "DYNAMIC_WIRE(Ed25519,Tier1), CBMEM TL, PCIe=2/2"

    elif scen == "rollback":
      errs = check_patterns(
          "coreboot.rollback",
          log_text,
          [
              "[openSFI-CB-RAM] UPCI Provenance: source=DEGRADED_FALLBACK board=qemu-q35-baseline",
              "auth=UNSIGNED",
              "reject=ROLLBACK",
              "[openSFI-CB-RAM] Installed ready SMBIOS Type 17 record",
              "[openSFI-CB-RAM] PCIe HW Cross-Check Summary: verified=2 mismatch=0 skipped=0",
          ],
      )
      if use_os:
        errs += check_regexes(
            "coreboot.rollback-os",
            log_text,
            [
                ("SMBIOS Type 17 rollback fallback", r"\[OS-AUDIT\] smbios\.type17:.*size=(?:2 GiB|2048 MB).*speed=4800 MT/s.*mfg=OCP-openSFI.*part=qemu-q35-baseline"),
                ("ACPI CEDT absent", r"\[OS-AUDIT\] acpi\.cedt: present=0"),
                ("OS audit completion", r"\[OS-AUDIT\] COMPLETE"),
            ],
        )
        if rc is None:
          errs.append("[coreboot.rollback-os] timed out before clean poweroff")
      base_sum = "DEGRADED_FALLBACK(rollback=0 rejected), CBMEM TL"

    elif scen == "reset":
      errs = check_patterns(
          "coreboot.reset",
          log_text,
          [
              "[openSFI-CB-ROM] Stage 2 requested warm reset (SFI_STATUS_RESET_REQUIRED); issuing platform reset",
              "[openSFI-CB-RAM] Log[1]: qemu-q35-val: reset convergence complete (pass=2)",
              "[openSFI-CB-RAM] UPCI Provenance: source=DYNAMIC_WIRE board=qemu-q35-reset-reconfig",
              "auth=ED25519",
              "tier=TIER1_HYBRID",
              "[openSFI-CB-RAM] Vendor Extension (0x2000): vendor_id=0x8086",
              "[openSFI-CB-RAM] Installed ready ACPI Table 'CEDT'",
              "[openSFI-CB-RAM] PCIe HW Cross-Check Summary: verified=2 mismatch=0 skipped=0",
          ],
      )
      if use_os:
        errs += check_regexes(
            "coreboot.reset-os",
            log_text,
            [
                ("Linux x86_64 boot", r"\[OS-AUDIT\] kernel=\S+ arch=x86_64 cpus=4"),
                ("SMBIOS Type 17 post-reset", r"\[OS-AUDIT\] smbios\.type17:.*size=(?:2 GiB|2048 MB).*speed=6400 MT/s.*mfg=OCP-openSFI.*part=qemu-q35-reset-reconfig"),
                ("SMBIOS Type 9 slot1", r"\[OS-AUDIT\] smbios\.type9: desig=SLOT_1_RESET_RECFG usage=Available"),
                ("SMBIOS Type 9 slot2", r"\[OS-AUDIT\] smbios\.type9: desig=SLOT_2_POST_RESET usage=Available"),
                ("ACPI CEDT table", r"\[OS-AUDIT\] acpi\.cedt: present=1 len=68 oem=OCPSFI"),
                ("OS audit completion", r"\[OS-AUDIT\] COMPLETE"),
            ],
        )
        if rc is None:
          errs.append("[coreboot.reset-os] timed out before clean poweroff")
      base_sum = "2-pass WARM_RESET converged (Ed25519,Tier1)"

    else:  # degraded
      errs = check_patterns(
          "coreboot.degraded",
          log_text,
          [
              "[openSFI-CB-RAM] UPCI Provenance: source=DEGRADED_FALLBACK board=qemu-q35-baseline",
              "auth=UNSIGNED",
              "[openSFI-CB-RAM] Installed ready SMBIOS Type 17 record",
              "[openSFI-CB-RAM] PCIe HW Cross-Check Summary: verified=2 mismatch=0 skipped=0",
          ],
      )
      if use_os:
        errs += check_regexes(
            "coreboot.degraded-os",
            log_text,
            [
                ("SMBIOS Type 17 fallback", r"\[OS-AUDIT\] smbios\.type17:.*size=(?:2 GiB|2048 MB).*speed=4800 MT/s.*mfg=OCP-openSFI.*part=qemu-q35-baseline"),
                ("SMBIOS Type 9 restored", r"\[OS-AUDIT\] smbios\.type9: desig=SLOT_2_NVME_X4 usage=Available"),
                ("ACPI CEDT absent", r"\[OS-AUDIT\] acpi\.cedt: present=0"),
                ("PCIe RP1 restored", r"\[OS-AUDIT\] pcie\.port: bdf=0000:00:04\.0 .*PresDet\+.*HPIrq\+"),
                ("OS audit completion", r"\[OS-AUDIT\] COMPLETE"),
            ],
        )
        if rc is None:
          errs.append("[coreboot.degraded-os] timed out before clean poweroff")
      base_sum = "DEGRADED_FALLBACK(bad sig), CBMEM TL, PCIe=2/2"

    os_sum = extract_os_summary(log_text) if use_os else ""
    summary = f"{base_sum}; {os_sum}" if os_sum else base_sum
    results.append(CheckResult(
        check_id=f"coreboot.{scen}",
        suite="coreboot",
        passed=(len(errs) == 0),
        duration_s=dt,
        summary=summary,
        errors=errs,
        log_path=log_path,
    ))
  return results


def _run_cortex_m7_mc(policy_blob: Path | None, log_path: Path) -> tuple[str, list[dict[str, Any]], bytes]:
  """Run 32-bit ARM Cortex-M7 MC firmware in QEMU mps2-an500 and parse its handoff."""
  if not CORTEX_M7_ELF.exists():
    raise click.ClickException("cortex-m7 ELF missing. Run: ./opensfi build cortex-m7")
  log_path.parent.mkdir(parents=True, exist_ok=True)
  if log_path.exists():
    log_path.unlink()
  cmd = [
      "qemu-system-arm",
      "-M", "mps2-an500",
      "-display", "none",
      "-monitor", "none",
      "-serial", f"file:{log_path}",
      "-semihosting-config", "enable=on,target=native",
      "-kernel", str(CORTEX_M7_ELF),
  ]
  if policy_blob is not None:
    cmd += ["-device", f"loader,file={policy_blob},addr=0x20008000"]
  res = run_cmd(cmd, timeout=10)
  text = log_path.read_text(errors="replace") if log_path.exists() else ""
  if res.returncode != 0:
    raise click.ClickException(f"Cortex-M7 QEMU exited rc={res.returncode}: {text[:240]}")

  ports: list[dict[str, Any]] = []
  for m in re.finditer(
      r"\[MC-M7\] BIFUR_PORT idx=(\d+) dev=(\d+) slot=(\d+) gen=(\d+) width=(\d+) en=(\d+) desig=(\S+)",
      text,
  ):
    ports.append({
        "idx": int(m.group(1)),
        "dev": int(m.group(2)),
        "slot": int(m.group(3)),
        "gen": int(m.group(4)),
        "width": int(m.group(5)),
        "en": int(m.group(6)),
        "desig": m.group(7),
    })

  tl_bytes = b""
  m_hex = re.search(r"\[MC-M7\] TL_HEX_BEGIN\s+(.*?)\s+\[MC-M7\] TL_HEX_END", text, re.S)
  if m_hex:
    hex_str = re.sub(r"\s+", "", m_hex.group(1))
    tl_bytes = bytes.fromhex(hex_str)
  return text, ports, tl_bytes


def _validate_tl_bytes_64bit(tl_bytes: bytes) -> bool:
  """Validate a 32-bit Cortex-M7 Transfer List buffer inside 64-bit libopensfi."""
  import ctypes

  lib_path = ROOT / "build/fidelity/libopensfi_tl_check.so"
  lib_path.parent.mkdir(parents=True, exist_ok=True)
  if not lib_path.exists() or (ROOT / "libopensfi/src/common/TransferList.c").stat().st_mtime > lib_path.stat().st_mtime:
    cc_res = run_cmd([
        "gcc", "-shared", "-fPIC", "-O2",
        "-I", str(ROOT / "libopensfi/include"),
        str(ROOT / "libopensfi/src/common/TransferList.c"),
        "-o", str(lib_path),
    ])
    if cc_res.returncode != 0:
      return False
  lib = ctypes.CDLL(str(lib_path))
  lib.XferListValidate.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
  lib.XferListValidate.restype = ctypes.c_uint64
  total_cap = max(len(tl_bytes), int.from_bytes(tl_bytes[12:16], "little") if len(tl_bytes) >= 16 else len(tl_bytes))
  buf = ctypes.create_string_buffer(tl_bytes, total_cap)
  return lib.XferListValidate(buf, total_cap) == 0


def verify_fidelity_suite(use_os: bool) -> list[CheckResult]:
  """Run high-fidelity simulation checks (TPM2 NV, real CXL Type 3, Cortex-M7, live bifurcation)."""
  results: list[CheckResult] = []
  fid_dir = ROOT / "build/fidelity"
  fid_dir.mkdir(parents=True, exist_ok=True)

  # 1. Persistent Host-FW Anti-Rollback (EDK2 Tpm2CommandLib over BOTH TIS & CRB) + Key Lifecycle
  t0 = time.monotonic()
  errs: list[str] = []
  tpm_log = fid_dir / "nv_rollback_security.log"
  if not shutil.which("swtpm"):
    errs.append("[fidelity.nv-rollback] swtpm binary not installed")
  elif not OVMF_CODE.exists():
    errs.append("[fidelity.nv-rollback] OVMF_CODE.fd missing")
  else:
    combined_logs: list[str] = []
    transports = [
        ("tpm-tis", [
            ("boot1_k2_rb2", POLICIES_DIR / "qemu-q35-alt-policy.k2.rb2.upci.sbin",
             ["source=DYNAMIC_WIRE", "auth=ED25519", "key_id=2", "nv_rb=ACTIVE(floor=2)"]),
            ("boot2_k1_rb1_downgrade", POLICIES_DIR / "qemu-q35-alt-policy.upci.sbin",
             ["source=DEGRADED_FALLBACK", "reject=ROLLBACK", "nv_rb=ACTIVE(floor=2)"]),
            ("boot3_k3_revoked", POLICIES_DIR / "qemu-q35-alt-policy.k3rev.upci.sbin",
             ["source=DEGRADED_FALLBACK", "reject=REVOKED_KEY", "nv_rb=ACTIVE(floor=2)"]),
            ("boot4_unsigned_strict", POLICIES_DIR / "qemu-q35-alt-policy.upci.bin",
             ["source=DEGRADED_FALLBACK", "reject=UNSIGNED", "nv_rb=ACTIVE(floor=2)"]),
        ]),
        ("tpm-crb", [
            ("boot1_k2_rb2", POLICIES_DIR / "qemu-q35-alt-policy.k2.rb2.upci.sbin",
             ["source=DYNAMIC_WIRE", "auth=ED25519", "key_id=2", "nv_rb=ACTIVE(floor=2)"]),
            ("boot2_k1_rb1_downgrade", POLICIES_DIR / "qemu-q35-alt-policy.upci.sbin",
             ["source=DEGRADED_FALLBACK", "reject=ROLLBACK", "nv_rb=ACTIVE(floor=2)"]),
        ]),
    ]
    for tpm_dev, boots in transports:
      with tempfile.TemporaryDirectory(prefix=f"opensfi_{tpm_dev}_") as tmp_s:
        tpm_dir = Path(tmp_s)
        sock = tpm_dir / "swtpm-sock"
        for label, blob, expect in boots:
          if not blob.exists():
            errs.append(f"[fidelity.nv-rollback.{tpm_dev}] missing policy {blob.name}")
            break
          if sock.exists():
            sock.unlink()
          sw_proc = subprocess.Popen(
              ["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={tpm_dir}",
               "--ctrl", f"type=unixio,path={sock}", "--log", "level=0"],
              stdout=subprocess.DEVNULL,
              stderr=subprocess.DEVNULL,
          )
          try:
            for _ in range(30):
              if sock.exists():
                break
              time.sleep(0.05)
            b_log = tpm_dir / f"{tpm_dev}_{label}.log"
            cmd = [
                "qemu-system-x86_64", "-machine", "q35", "-smp", "4", "-m", "2048",
                "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
                "-chardev", f"socket,id=chrtpm,path={sock}",
                "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
                "-device", f"{tpm_dev},tpmdev=tpm0",
                "-device", "pcie-root-port,id=rp0,slot=1,chassis=1,bus=pcie.0,addr=0x3",
                "-fw_cfg", f"name=opt/opensfi/upci_policy,file={blob}",
                "-display", "none", "-monitor", "none", "-serial", f"file:{b_log}", "-no-reboot",
            ]
            text, _, _ = run_qemu_capture(cmd, b_log, timeout_s=10)
            combined_logs.append(f"=== {tpm_dev}::{label} ===\n{text}\n")
            errs += check_patterns(f"fidelity.nv-rollback.{tpm_dev}.{label}", text, expect)
          finally:
            sw_proc.terminate()
            try:
              sw_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
              sw_proc.kill()
              sw_proc.wait()
    tpm_log.write_text("\n".join(combined_logs), encoding="utf-8")

  results.append(CheckResult(
      check_id="fidelity.nv-rollback",
      suite="fidelity",
      passed=(len(errs) == 0),
      duration_s=time.monotonic() - t0,
      summary="host EDK2 Tpm2CommandLib over TIS+CRB: 1->2 ratchet, downgrade/K3/unsigned rejected",
      errors=errs,
      log_path=tpm_log,
  ))

  # 2. Real QEMU pxb-cxl + cxl-type3 + pxb-pcie Multi-Root-Bridge Discovery
  t0 = time.monotonic()
  errs = []
  cxl_log = fid_dir / "cxl_multibus.log"
  if not OVMF_CODE.exists():
    errs.append("[fidelity.cxl-multibus] OVMF_CODE.fd missing")
  else:
    cmd = [
        "qemu-system-x86_64", "-machine", "q35,cxl=on", "-smp", "8", "-m", "2048",
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-object", "memory-backend-ram,id=cxl-mem1,size=256M",
        "-device", "pxb-pcie,bus_nr=0x20,id=pci.1,bus=pcie.0,addr=0x5",
        "-device", "pcie-root-port,id=rp_pxb,slot=5,chassis=5,bus=pci.1,addr=0x0,x-width=8,x-speed=32",
        "-device", "pxb-cxl,bus_nr=0x40,id=cxl.1,bus=pcie.0,addr=0x6",
        "-device", "cxl-rp,port=0,bus=cxl.1,id=cxl_rp0,chassis=0,slot=6",
        "-device", "cxl-type3,bus=cxl_rp0,volatile-memdev=cxl-mem1,id=cxl-vmem0",
        "-M", "cxl-fmw.0.targets.0=cxl.1,cxl-fmw.0.size=256M",
        "-display", "none", "-monitor", "none", "-serial", f"file:{cxl_log}", "-no-reboot",
    ]
    text, _, _ = run_qemu_capture(cmd, cxl_log, timeout_s=10)
    errs += check_patterns(
        "fidelity.cxl-multibus",
        text,
        [
            "[openSFI-DXE] CPU Topology: arch=x86_64 cpus=8",
            "[openSFI-DXE] Resource: type=7 base=0x00000004C0000000 len=0x0000000010000000 (256 MiB)",
            "[openSFI-DXE] NUMA Affinity: domain=1 type=3 base=0x00000004C0000000",
            "live CXL host/DVSEC discovered (CXL memory separated from DDR5)",
            "Port[0] 0000:20:00.0",
            "Port[1] 0000:40:00.0",
            "[CXL]",
            "[openSFI-DXE] Installed ready ACPI Table 'CEDT'",
            "CxlDriverBindingStart: CXL driver binding succeeded",
        ],
    )
  results.append(CheckResult(
      check_id="fidelity.cxl-multibus",
      suite="fidelity",
      passed=(len(errs) == 0),
      duration_s=time.monotonic() - t0,
      summary="pxb-pcie(0x20) + pxb-cxl(0x40) + cxl-type3 + Type7 CXL mem + CEDT",
      errors=errs,
      log_path=cxl_log,
  ))

  # 3. True 32-bit ARMv7E-M Cortex-M7 Co-Processor -> 64-bit Transfer List ABI Interop
  t0 = time.monotonic()
  errs = []
  m7_log = fid_dir / "cortex_m7_abi.log"
  if not CORTEX_M7_ELF.exists():
    errs.append("[fidelity.cortex-m7-abi] cortex-m7 ELF missing (run: ./opensfi build cortex-m7)")
  else:
    try:
      txt_ok, ports_ok, tl_ok = _run_cortex_m7_mc(POLICIES_DIR / "qemu-bifur-2x8.upci.sbin", fid_dir / "m7_ok.log")
      txt_rev, ports_rev, _ = _run_cortex_m7_mc(POLICIES_DIR / "qemu-q35-alt-policy.k3rev.upci.sbin", fid_dir / "m7_rev.log")
      txt_uns, _, _ = _run_cortex_m7_mc(POLICIES_DIR / "qemu-bifur-2x8.upci.bin", fid_dir / "m7_uns.log")
      m7_log.write_text(f"=== K2 2x8 ===\n{txt_ok}\n=== K3 REVOKED ===\n{txt_rev}\n=== UNSIGNED ===\n{txt_uns}\n", encoding="utf-8")
      errs += check_patterns("fidelity.m7.ok", txt_ok, [
          "ptr_bits=32", "Ed25519=PASS mode=DYNAMIC_WIRE key_id=2 rollback=2",
          "TRANSFER_LIST: sig=0x4a0fb10b ver=2", "valid=PASS",
      ])
      if len(ports_ok) != 2 or ports_ok[0]["width"] != 8 or ports_ok[1]["width"] != 8:
        errs.append(f"[fidelity.m7.ok] expected 2x8 ports, got {ports_ok}")
      if not tl_ok or not _validate_tl_bytes_64bit(tl_ok):
        errs.append(f"[fidelity.m7.abi] 64-bit XferListValidate failed on 32-bit M7 TL ({len(tl_ok)} B)")
      errs += check_patterns("fidelity.m7.revoked", txt_rev, ["Ed25519=REJECTED mode=DEGRADED_FALLBACK reject=REVOKED_KEY"])
      if len(ports_rev) != 1 or ports_rev[0]["width"] != 16:
        errs.append(f"[fidelity.m7.revoked] expected safe 1x16 fallback, got {ports_rev}")
      errs += check_patterns("fidelity.m7.unsigned", txt_uns, ["Ed25519=REJECTED mode=DEGRADED_FALLBACK reject=UNSIGNED"])
    except Exception as exc:
      errs.append(str(exc))
  results.append(CheckResult(
      check_id="fidelity.cortex-m7-abi",
      suite="fidelity",
      passed=(len(errs) == 0),
      duration_s=time.monotonic() - t0,
      summary="32-bit ARMv7E-M mps2-an500 (9.4 KiB) -> 64-bit TL v2 ABI PASS",
      errors=errs,
      log_path=m7_log,
  ))

  # 4. Zero-Patch 3-Boot Live PCIe Bifurcation (1x16 -> 2x8 -> 1x16) + Populated NVMe Endpoints
  t0 = time.monotonic()
  errs = []
  bifur_log = fid_dir / "live_bifur_3boot.log"
  if not (CORTEX_M7_ELF.exists() and OVMF_CODE.exists()):
    errs.append("[fidelity.live-bifur] missing cortex-m7 ELF or OVMF_CODE.fd")
  else:
    tampered_2x8 = fid_dir / "qemu-bifur-2x8.tampered.upci.sbin"
    raw_2x8 = bytearray((POLICIES_DIR / "qemu-bifur-2x8.upci.sbin").read_bytes())
    raw_2x8[30] ^= 0xFF
    tampered_2x8.write_bytes(bytes(raw_2x8))

    b_cases = [
        ("boot1_1x16", POLICIES_DIR / "qemu-bifur-1x16.upci.sbin", 1, 16, ["OPENSFI_PE0_X16"]),
        ("boot2_2x8", POLICIES_DIR / "qemu-bifur-2x8.upci.sbin", 2, 8, ["OPENSFI_PE0_2X8_A", "OPENSFI_PE0_2X8_B"]),
        ("boot3_tamper_revert", tampered_2x8, 1, 16, ["SLOT_1_PRIMARY_X8"]),
    ]
    all_logs: list[str] = []
    for label, pol_path, exp_ports, exp_width, exp_slots in b_cases:
      mc_txt, mc_ports, _ = _run_cortex_m7_mc(pol_path, fid_dir / f"mc_{label}.log")
      if len(mc_ports) != exp_ports:
        errs.append(f"[fidelity.live-bifur.{label}] MC emitted {len(mc_ports)} ports (expected {exp_ports})")
        continue
      # Map Cortex-M7 resolved ports directly onto unmodified QEMU pcie-root-ports + populated NVMe drives
      host_log = fid_dir / f"host_{label}.log"
      speed_map = {1: "2_5", 2: "5", 3: "8", 4: "16", 5: "32", 6: "64"}
      cmd = [
          "qemu-system-x86_64", "-machine", "q35", "-smp", "4", "-m", "2048",
          "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
          "-fw_cfg", f"name=opt/opensfi/upci_policy,file={pol_path}",
      ]
      for p in mc_ports:
        rp_id = f"rp{p['idx']}"
        sp = speed_map.get(p["gen"], "32")
        cmd += [
            "-device", f"pcie-root-port,id={rp_id},slot={p['slot']},chassis={p['slot']},bus=pcie.0,addr=0x{p['dev']:x},x-width={p['width']},x-speed={sp}",
            "-drive", f"if=none,id=nvme_d{p['idx']},driver=null-co,size=16M",
            "-device", f"nvme,drive=nvme_d{p['idx']},serial=OPENSFI{p['idx']},bus={rp_id}",
        ]
      if use_os and has_linux_x86():
        cmd += [
            "-kernel", str(LINUX_X86_KERNEL),
            "-initrd", str(LINUX_X86_INITRD),
            "-append", "console=ttyS0,115200 opensfi.audit=1 opensfi.poweroff=1",
        ]
      cmd += ["-display", "none", "-monitor", "none", "-serial", f"file:{host_log}", "-no-reboot"]
      h_txt, rc, _ = run_qemu_capture(cmd, host_log, timeout_s=30 if use_os else 10)
      all_logs.append(f"=== {label} (MC -> Host) ===\n{mc_txt}\n{h_txt}\n")

      errs += check_patterns(f"fidelity.live-bifur.{label}", h_txt, [
          f"ports={exp_ports}",
          f"PCIe HW Cross-Check Summary: verified={exp_ports} mismatch=0 skipped=0",
      ] + exp_slots)
      if use_os and has_linux_x86():
        nvme_cnt = len(re.findall(r"\[OS-AUDIT\] pci\.dev:.*\[0108\]", h_txt))
        if nvme_cnt != exp_ports:
          errs.append(f"[fidelity.live-bifur.{label}-os] expected {exp_ports} NVMe endpoints in lspci, saw {nvme_cnt}")
        errs += check_regexes(f"fidelity.live-bifur.{label}-os", h_txt, [
            (f"RP0 width x{exp_width}", rf"\[OS-AUDIT\] pcie\.port: bdf=0000:00:03\.0 .*Speed 32GT/s.*Width x{exp_width}"),
            ("ACPI dynamic SFIPCIE SSDT", r"\[OS-AUDIT\] acpi\.ssdt\.sfipcie: present=1 .*oem=OCPSFI"),
            ("ACPI OSFI provenance device", r"\[OS-AUDIT\] acpi\.osfi: present=1 path=\\_SB_\.OSFI status=15"),
            ("Zero Linux ACPI errors", r"\[OS-AUDIT\] acpi\.errors=0"),
            ("OS audit completion", r"\[OS-AUDIT\] COMPLETE"),
        ])
        if exp_ports == 2:
          errs += check_regexes(f"fidelity.live-bifur.{label}-os", h_txt, [
              ("RP1 materialized x8", r"\[OS-AUDIT\] pcie\.port: bdf=0000:00:04\.0 .*Speed 32GT/s.*Width x8"),
          ])
        elif "bdf=0000:00:04.0" in h_txt:
          errs.append(f"[fidelity.live-bifur.{label}-os] 0000:00:04.0 should not exist in 1x16 mode")
        if rc is None:
          errs.append(f"[fidelity.live-bifur.{label}-os] timed out before clean poweroff")
    bifur_log.write_text("\n".join(all_logs), encoding="utf-8")

  results.append(CheckResult(
      check_id="fidelity.live-bifur",
      suite="fidelity",
      passed=(len(errs) == 0),
      duration_s=time.monotonic() - t0,
      summary="MC-M7 -> unmodified QEMU 1x16->2x8->1x16 Gen5 + live NVMe" + (" + Linux lspci" if use_os else ""),
      errors=errs,
      log_path=bifur_log,
  ))
  return results


def verify_sanitize_suite() -> list[CheckResult]:
  t0 = time.monotonic()
  banned = [
      "do not distribute",
      "internal only",
      "strictly confidential",
      "company confidential",
  ]
  extra_deny = os.environ.get("OPENSFI_SANITIZE_DENY_FILE")
  if extra_deny and Path(extra_deny).is_file():
    for line in Path(extra_deny).read_text(errors="ignore").splitlines():
      tok = line.strip().lower()
      if tok and not tok.startswith("#"):
        banned.append(tok)
  skip_dirs = {"third_party", "build", ".git", ".venv", "__pycache__", ".pytest_cache"}
  skip_suffixes = {".bin", ".sbin", ".o", ".a", ".so", ".pyc", ".img", ".fd", ".rom", ".gz", ".xz"}
  errs: list[str] = []
  scanned = 0
  for dirpath, dirnames, filenames in os.walk(ROOT):
    dirnames[:] = [d for d in dirnames if d not in skip_dirs]
    for fname in filenames:
      p = Path(dirpath) / fname
      if p.suffix in skip_suffixes or p.name == "opensfi_cli.py":
        continue
      try:
        low = p.read_text(errors="ignore").lower()
      except OSError:
        continue
      scanned += 1
      rel = p.relative_to(ROOT)
      for term in banned:
        if term in low:
          errs.append(f"[sanitize] found {term!r} in {rel}")
  return [CheckResult(
      check_id="sanitize.repo",
      suite="sanitize",
      passed=(len(errs) == 0),
      duration_s=time.monotonic() - t0,
      summary=f"{scanned} tracked/source files scanned, 0 prohibited markers",
      errors=errs,
  )]


# ---------------------------------------------------------------------------
# CLI Commands
# ---------------------------------------------------------------------------

@click.group(context_settings=CTX_SETTINGS)
def cli() -> None:
  """OCP openSFI (FAS v0.5) and UPCI (v0.2) reference stack CLI.

  \b
  Examples:
    ./opensfi list
    ./opensfi verify
    ./opensfi verify uboot-sbsa -s dynamic -v
    ./opensfi boot -t ovmf -s dynamic --interactive
    ./opensfi policy inspect build/policies/qemu-q35-alt-policy.upci.sbin
    ./opensfi policy diff upcic/boards/qemu_q35_baseline.yaml upcic/boards/qemu_q35_alt_policy.yaml
  """


@cli.command("list")
def cmd_list() -> None:
  """Show targets, scenarios, guest images, and UPCI policies."""
  click.echo("Firmware Targets:")
  fw_rows = [
      [
          "sbsa", "aarch64", "TF-A BL2 + EDK2 SbsaQemu", "QemuSbsaVal", "0xf0000000",
          f"built ({fmt_bytes(SBSA_FLASH0.stat().st_size)})" if SBSA_FLASH0.exists() else "missing",
      ],
      [
          "uboot-sbsa", "aarch64", "TF-A BL2 + U-Boot qemu-sbsa", "QemuSbsaVal", "0xf0000000",
          f"built ({fmt_bytes(SBSA_UBOOT_BIN.stat().st_size)})" if SBSA_UBOOT_BIN.exists() else "missing",
      ],
      [
          "ovmf", "x86_64", "EDK2 OvmfPkgX64 (Q35)", "QemuQ35Val", "0xe0000000",
          f"built ({fmt_bytes(OVMF_CODE.stat().st_size)})" if OVMF_CODE.exists() else "missing",
      ],
      [
          "coreboot", "x86_64", "coreboot qemu-q35", "QemuQ35Val", "0xb0000000",
          f"built ({fmt_bytes(COREBOOT_ROM.stat().st_size)})" if COREBOOT_ROM.exists() else "missing",
      ],
  ]
  print_table(["Target", "Arch", "Host Firmware", "VAL", "ECAM Base", "Status"], fw_rows)

  click.echo("\nGuest Linux Images (Buildroot):")
  os_rows = [
      [
          "linux-x86", "x86_64",
          f"bzImage {fmt_bytes(LINUX_X86_KERNEL.stat().st_size)} + initrd {fmt_bytes(LINUX_X86_INITRD.stat().st_size)}"
          if has_linux_x86() else "missing (run: ./opensfi build linux-x86)",
      ],
      [
          "linux-arm64", "aarch64",
          f"Image {fmt_bytes(LINUX_ARM64_KERNEL.stat().st_size)} + initrd {fmt_bytes(LINUX_ARM64_INITRD.stat().st_size)}"
          if (LINUX_ARM64_KERNEL.exists() and LINUX_ARM64_INITRD.exists())
          else "missing (run: ./opensfi build linux-arm64)",
      ],
  ]
  print_table(["Image", "Arch", "Status"], os_rows)

  click.echo("\nScenarios:")
  scen_rows = [
      ["baseline", "sbsa, uboot-sbsa, ovmf, coreboot", "Compiled static fallback UPCI policy (STATIC_FALLBACK)"],
      ["dynamic", "sbsa, uboot-sbsa, ovmf, coreboot", "Ed25519-signed runtime UPCI policy (Tier 1/2 -> DYNAMIC_WIRE)"],
      ["degraded", "sbsa, uboot-sbsa, ovmf, coreboot", "Tampered Ed25519 signature -> fail-closed fallback (DEGRADED_FALLBACK)"],
      ["rollback", "sbsa, uboot-sbsa, ovmf, coreboot", "Valid Ed25519 signature with rollback=0 < floor -> fail-closed reject"],
      ["reset", "ovmf, coreboot", "Live 2-pass SFI_STATUS_RESET_REQUIRED warm reset -> convergence"],
      ["numa", "sbsa", "2-node QEMU NUMA -> 0x1008 Transfer Entries -> Linux node0/node1"],
      ["i440fx", "ovmf", "Unsupported chipset negative test (SFI_STATUS_UNSUPPORTED_SOC)"],
  ]
  print_table(["Scenario", "Targets", "Behavior"], scen_rows)

  click.echo("\nUPCI v0.2 Board Policies:")
  pol_rows: list[list[str]] = []
  for ypath in sorted((ROOT / "upcic/boards").glob("*.yaml")):
    raw = yaml.safe_load(ypath.read_text(encoding="utf-8"))
    bname = raw.get("platform", {}).get("name", "-")
    bpath = POLICIES_DIR / f"{bname}.upci.bin"
    spath = POLICIES_DIR / f"{bname}.upci.sbin"
    wire_str = f"{bpath.stat().st_size} B" if bpath.exists() else "not compiled"
    if spath.exists():
      wire_str += f" (signed: {spath.stat().st_size} B)"
    pol_rows.append([str(ypath.relative_to(ROOT)), bname, wire_str])
  print_table(["YAML Source", "Board Name", "Wire Blob"], pol_rows)


@cli.command("build")
@click.argument(
    "components",
    nargs=-1,
    type=click.Choice(
        ["firmware", "all", "policies", "libopensfi", "cortex-m7", "sbsa", "uboot-sbsa", "ovmf", "coreboot",
         "linux-x86", "linux-arm64", "linux", "sbsa-esp"],
        case_sensitive=False,
    ),
)
@click.option("-j", "--jobs", default=lambda: os.cpu_count() or 4, show_default="nproc", type=int,
              help="Parallel build job count.")
@click.option("--with-linux", is_flag=True, help="Include Buildroot Linux builds when building firmware/all.")
@click.option("--no-payload", is_flag=True, help="Build coreboot with CONFIG_PAYLOAD_NONE=y.")
def cmd_build(components: tuple[str, ...], jobs: int, with_linux: bool, no_payload: bool) -> None:
  """Build firmware images, libraries, policies, or Buildroot Linux guests.

  Component groups:
    firmware   policies + libopensfi + sbsa + uboot-sbsa + ovmf + coreboot
    linux      linux-x86 + linux-arm64 + sbsa-esp
    all        firmware (+ linux if --with-linux is set)
  """
  if not components:
    ctx = click.get_current_context()
    click.echo(ctx.get_help())
    return

  ordered: list[str] = []
  for comp in components:
    c = comp.lower()
    if c in {"firmware", "all"}:
      if with_linux:
        for sub in ("linux-x86", "linux-arm64"):
          if sub not in ordered:
            ordered.append(sub)
      for sub in ("policies", "libopensfi", "cortex-m7", "sbsa", "uboot-sbsa", "ovmf", "coreboot"):
        if sub == "cortex-m7" and not shutil.which("arm-none-eabi-gcc"):
          continue
        if sub not in ordered:
          ordered.append(sub)
      if with_linux and "sbsa-esp" not in ordered:
        ordered.append("sbsa-esp")
    elif c == "linux":
      for sub in ("linux-x86", "linux-arm64", "sbsa-esp"):
        if sub not in ordered:
          ordered.append(sub)
    else:
      if c not in ordered:
        ordered.append(c)

  t0 = time.monotonic()
  for comp in ordered:
    if comp == "policies":
      do_build_policies()
    elif comp == "libopensfi":
      do_build_libopensfi(jobs)
    elif comp == "cortex-m7":
      do_build_cortex_m7()
    elif comp == "sbsa":
      do_build_sbsa(jobs)
    elif comp == "uboot-sbsa":
      do_build_uboot(jobs)
    elif comp == "ovmf":
      do_build_ovmf(jobs)
    elif comp == "coreboot":
      do_build_coreboot(jobs, with_linux_payload=not no_payload)
    elif comp == "linux-x86":
      do_build_buildroot("x86_64", jobs)
    elif comp == "linux-arm64":
      do_build_buildroot("aarch64", jobs)
    elif comp == "sbsa-esp":
      esp = build_sbsa_esp_image(interactive=False)
      click.echo(f"[build] sbsa-esp -> {esp.relative_to(ROOT)} ({fmt_bytes(esp.stat().st_size)})")

  click.echo(f"Build completed in {time.monotonic() - t0:.1f}s.")


@cli.command("verify")
@click.argument(
    "suites",
    nargs=-1,
    type=click.Choice(
        ["all", "unit", "plugin", "sbsa", "uboot-sbsa", "ovmf", "coreboot", "fidelity", "footprint", "sanitize"],
        case_sensitive=False,
    ),
)
@click.option("-s", "--scenario", default="all", show_default=True,
              type=click.Choice(["all", "baseline", "dynamic", "degraded", "rollback", "reset", "numa", "i440fx"],
                                case_sensitive=False),
              help="Filter scenarios for firmware suites.")
@click.option("--os/--no-os", "os_mode", default=None,
              help="Enable or disable Linux guest OS handoff checks (default: auto if guest images exist).")
@click.option("-v", "--verbose", is_flag=True, help="Show OS-audit lines and log tails on failure.")
@click.option("--json-out", type=click.Path(path_type=Path), default=None,
              help="Write structured verification results to a JSON file.")
def cmd_verify(
    suites: tuple[str, ...],
    scenario: str,
    os_mode: bool | None,
    verbose: bool,
    json_out: Path | None,
) -> None:
  """Run unit, plugin SDK, conformance, firmware, and Linux OS handoff verification."""
  selected = [s.lower() for s in suites] if suites else ["all"]
  if "all" in selected:
    run_suites = ["unit", "plugin", "sbsa", "uboot-sbsa", "ovmf", "coreboot", "fidelity", "footprint", "sanitize"]
  else:
    run_suites = selected

  use_os_x86 = has_linux_x86() if os_mode is None else os_mode
  use_os_arm64 = has_linux_arm64() if os_mode is None else os_mode
  if os_mode is True:
    if any(s in run_suites for s in ("ovmf", "coreboot")) and not has_linux_x86():
      raise click.ClickException("--os requested but x86_64 Linux image is missing (run: ./opensfi build linux-x86)")
    if any(s in run_suites for s in ("sbsa", "uboot-sbsa")) and not has_linux_arm64():
      raise click.ClickException("--os requested but aarch64 Linux image is missing (run: ./opensfi build linux-arm64)")

  results: list[CheckResult] = []
  t_total = time.monotonic()

  for suite in run_suites:
    if suite == "unit":
      results.extend(verify_unit_suite())
    elif suite == "plugin":
      results.extend(verify_plugin_suite())
    elif suite == "sbsa":
      results.extend(verify_sbsa_suite(use_os=use_os_arm64, scenario_filter=scenario.lower()))
    elif suite == "uboot-sbsa":
      results.extend(verify_uboot_sbsa_suite(use_os=use_os_arm64, scenario_filter=scenario.lower()))
    elif suite == "ovmf":
      results.extend(verify_ovmf_suite(use_os=use_os_x86, scenario_filter=scenario.lower()))
    elif suite == "coreboot":
      results.extend(verify_coreboot_suite(use_os=use_os_x86, scenario_filter=scenario.lower()))
    elif suite == "fidelity":
      results.extend(verify_fidelity_suite(use_os=use_os_x86))
    elif suite == "footprint":
      t0 = time.monotonic()
      rep = fp_mod.collect_report()
      out_dir = ROOT / "build/reports"
      out_dir.mkdir(parents=True, exist_ok=True)
      (out_dir / "footprint.json").write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
      (out_dir / "footprint.md").write_text(fp_mod.render_markdown(rep), encoding="utf-8")
      results.append(CheckResult(
          check_id="report.footprint",
          suite="footprint",
          passed=True,
          duration_s=time.monotonic() - t0,
          summary="build/reports/footprint.{md,json}",
          errors=[],
      ))
    elif suite == "sanitize":
      results.extend(verify_sanitize_suite())

  rows = [
      [
          "PASS" if r.passed else "FAIL",
          r.check_id,
          f"{r.duration_s:.1f}s",
          r.summary if r.passed else r.errors[0],
      ]
      for r in results
  ]
  print_table(["Status", "Check", "Time", "Details"], rows)

  for r in results:
    if not r.passed:
      click.echo(f"\nFailure details for {r.check_id}:")
      for err in r.errors:
        click.echo(f"  - {err}")
      if r.log_path and r.log_path.exists():
        click.echo(f"  Log: {r.log_path.relative_to(ROOT)}")
        if verbose:
          tail = r.log_path.read_text(errors="replace").splitlines()[-30:]
          for line in tail:
            click.echo(f"    | {line}")
    elif verbose and r.log_path and r.log_path.exists():
      audit_lines = [
          ln for ln in r.log_path.read_text(errors="replace").splitlines()
          if "[OS-AUDIT]" in ln or "UPCI Provenance:" in ln or "PCIe HW Cross-Check Summary:" in ln
      ]
      if audit_lines:
        click.echo(f"\n[{r.check_id}] Key telemetry:")
        for ln in audit_lines:
          click.echo(f"  {ln}")

  passed = sum(1 for r in results if r.passed)
  click.echo(f"\nResult: {passed}/{len(results)} checks passed in {time.monotonic() - t_total:.1f}s.")

  if json_out is not None:
    json_out.parent.mkdir(parents=True, exist_ok=True)
    payload = [
        {
            "check_id": r.check_id,
            "suite": r.suite,
            "passed": r.passed,
            "duration_s": round(r.duration_s, 3),
            "summary": r.summary,
            "errors": r.errors,
            "log_path": str(r.log_path.relative_to(ROOT)) if r.log_path else None,
        }
        for r in results
    ]
    json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

  if passed != len(results):
    sys.exit(1)


@cli.command("boot")
@click.option("-t", "--target", required=True,
              type=click.Choice(["sbsa", "uboot-sbsa", "ovmf", "coreboot"], case_sensitive=False),
              help="QEMU firmware target to boot.")
@click.option("-s", "--scenario", default="baseline", show_default=True,
              type=click.Choice(["baseline", "dynamic", "degraded", "rollback", "reset", "numa", "i440fx"], case_sensitive=False),
              help="Policy/hardware scenario.")
@click.option("-p", "--policy", type=click.Path(exists=True, path_type=Path), default=None,
              help="Explicit .upci.bin or .upci.sbin blob to inject (overrides scenario).")
@click.option("--os/--firmware-only", "use_os", default=None,
              help="Boot Linux guest image (default: enabled when image is built).")
@click.option("-i", "--interactive", is_flag=True,
              help="Attach interactive serial console without auto-poweroff.")
@click.option("--timeout", "timeout_s", default=None, type=int,
              help="Timeout in seconds for non-interactive runs.")
@click.option("--log", "log_path", type=click.Path(path_type=Path), default=None,
              help="Save serial output to file (non-interactive mode).")
@click.option("--print-cmd", is_flag=True, help="Print QEMU command line before executing.")
def cmd_boot(
    target: str,
    scenario: str,
    policy: Path | None,
    use_os: bool | None,
    interactive: bool,
    timeout_s: int | None,
    log_path: Path | None,
    print_cmd: bool,
) -> None:
  """Boot a QEMU target with live serial output or an interactive console."""
  t = target.lower()
  s = scenario.lower()

  if s == "i440fx" and t != "ovmf":
    raise click.ClickException("Scenario 'i440fx' applies only to target 'ovmf'.")

  if use_os is None:
    if s == "i440fx":
      effective_os = False
    elif t in {"sbsa", "uboot-sbsa"}:
      effective_os = has_linux_arm64()
    else:
      effective_os = has_linux_x86()
  else:
    effective_os = use_os

  policy_blob = resolve_policy_blob(t, s, policy)
  capture_dir = "u-boot" if t == "uboot-sbsa" else t
  capture_log = log_path or (ROOT / f"build/{capture_dir}/boot_{s}.log")
  cmd = build_qemu_command(
      t, s, policy_blob,
      use_os=effective_os,
      interactive=interactive,
      log_path=None if interactive else capture_log,
  )

  if print_cmd:
    click.echo(" ".join(cmd), err=True)

  if interactive:
    click.echo("Interactive serial console attached (exit QEMU: Ctrl-A then X).", err=True)
    proc = subprocess.run(cmd, cwd=str(ROOT))
    sys.exit(proc.returncode)

  effective_timeout = timeout_s if timeout_s is not None else (60 if (t in {"sbsa", "uboot-sbsa"} and effective_os) else 30 if effective_os else 15)
  _, rc, dt = run_qemu_capture(cmd, capture_log, timeout_s=effective_timeout, stream_output=True)
  state = f"exited ({rc})" if rc is not None else f"stopped after {effective_timeout}s timeout"
  click.echo(f"\n[opensfi] {t}/{s} {state} in {dt:.1f}s (log: {capture_log.relative_to(ROOT)})", err=True)


@cli.group("policy", context_settings=CTX_SETTINGS)
def grp_policy() -> None:
  """Validate, compile, sign, inspect, or diff UPCI v0.2 platform policies."""


@grp_policy.command("validate")
@click.argument("yaml_file", type=click.Path(exists=True, path_type=Path))
def cmd_policy_validate(yaml_file: Path) -> None:
  """Validate a UPCI v0.2 YAML policy against schema and lane constraints."""
  try:
    raw = yaml.safe_load(yaml_file.read_text(encoding="utf-8"))
    policy = UpciPlatformPolicy.model_validate(raw)
    ir = build_platform_ir(policy)
  except (Exception, IrValidationError) as exc:
    raise click.ClickException(str(exc)) from exc

  ports = sum(len(c.subports) for s in ir.sockets for c in s.io_complexes)
  click.echo(
      f"VALID: board={ir.platform_name} rev={ir.revision} sockets={len(ir.sockets)} "
      f"ports={ports} vendor_ext={len(ir.vendor_extensions)}"
  )


@grp_policy.command("compile")
@click.argument("yaml_file", type=click.Path(exists=True, path_type=Path))
@click.option("-t", "--target", "target_id", default="opensfi:wire", show_default=True,
              help="Compiler output plugin (run './opensfi policy targets' to list).")
@click.option("-m", "--target-map", "target_map", default=None,
              help="Silicon target descriptor name or YAML path.")
@click.option("-o", "--output-dir", "output_dir", default=str(POLICIES_DIR), show_default=True,
              type=click.Path(path_type=Path), help="Output directory for generated artifacts.")
def cmd_policy_compile(
    yaml_file: Path,
    target_id: str,
    target_map: str | None,
    output_dir: Path,
) -> None:
  """Compile a UPCI v0.2 YAML file into wire blobs, C fallbacks, or docs."""
  plugins = discover_plugins()
  if target_id not in plugins:
    raise click.ClickException(f"Unknown target '{target_id}'. Available: {', '.join(sorted(plugins))}")
  try:
    raw = yaml.safe_load(yaml_file.read_text(encoding="utf-8"))
    ir = build_platform_ir(UpciPlatformPolicy.model_validate(raw))
    tmap = load_target_descriptor(target_map)
  except Exception as exc:
    raise click.ClickException(str(exc)) from exc

  output_dir.mkdir(parents=True, exist_ok=True)
  for art in plugins[target_id].generate(ir, target_map=tmap):
    dest = output_dir / art.filename
    if isinstance(art.content, bytes):
      dest.write_bytes(art.content)
    else:
      dest.write_text(art.content, encoding="utf-8")
    click.echo(f"Wrote {dest} ({art.description})")


@grp_policy.command("sign")
@click.argument("blob_file", type=click.Path(exists=True, path_type=Path))
@click.option("-k", "--key", "key_path", default=str(DEMO_ED25519_KEY), show_default=True,
              type=click.Path(exists=True, path_type=Path), help="Ed25519 PKCS#8 PEM private key.")
@click.option("-o", "--output", "out_path", type=click.Path(path_type=Path), default=None,
              help="Output signed envelope path (default: <input>.sbin).")
@click.option("--key-id", default=1, show_default=True, type=int, help="Monotonic key identifier.")
@click.option("--rollback", default=1, show_default=True, type=int, help="Anti-rollback policy counter.")
def cmd_policy_sign(
    blob_file: Path,
    key_path: Path,
    out_path: Path | None,
    key_id: int,
    rollback: int,
) -> None:
  """Wrap a compiled .upci.bin wire blob in an Ed25519 signed UPCI envelope."""
  dest = out_path or blob_file.with_suffix(".sbin")
  try:
    signed = sign_wire_blob(
        blob_file.read_bytes(),
        key_path,
        key_id=key_id,
        rollback_version=rollback,
    )
  except Exception as exc:
    raise click.ClickException(str(exc)) from exc
  dest.parent.mkdir(parents=True, exist_ok=True)
  dest.write_bytes(signed)
  click.echo(
      f"Wrote {dest} ({len(signed)} B, algo=Ed25519 key_id={key_id} rollback={rollback})"
  )


@grp_policy.command("inspect")
@click.argument("blob_file", type=click.Path(exists=True, path_type=Path))
@click.option("--json", "as_json", is_flag=True, help="Output raw decoded JSON.")
def cmd_policy_inspect(blob_file: Path, as_json: bool) -> None:
  """Decode header, signature envelope (if signed), CRC32, and TLV records."""
  raw = blob_file.read_bytes()
  try:
    sig_meta, wire_bytes = unwrap_signed_envelope(raw)
    dec = decode_wire_blob(wire_bytes)
  except Exception as exc:
    raise click.ClickException(str(exc)) from exc

  if as_json:
    out_obj: dict[str, Any] = {
        "signed_envelope": sig_meta,
        "version": f"0x{dec.version:08x}",
        "total_length": dec.total_length,
        "crc32": f"0x{dec.crc32:08x}",
        "crc_valid": dec.crc_valid,
        "target_soc_id": f"0x{dec.target_soc_id:08x}",
        "tag_count": dec.tag_count,
        "flags": f"0x{dec.flags:04x}",
        "tags": dec.tags,
    }
    click.echo(json.dumps(out_obj, indent=2))
  else:
    if sig_meta is not None:
      click.echo(
          f"Signed Envelope: Magic=UCPS  Algo={sig_meta['algorithm']}  "
          f"KeyId={sig_meta['key_id']}  Rollback={sig_meta['rollback_version']}  "
          f"Payload={sig_meta['payload_length']} B  Sig={sig_meta['signature_hex']}"
      )
    click.echo(
        f"File: {blob_file}  Bytes: {dec.total_length}  Version: 0x{dec.version:08x}  "
        f"TargetSoC: 0x{dec.target_soc_id:08x}  Flags: 0x{dec.flags:04x}  "
        f"CRC32: 0x{dec.crc32:08x} ({'VALID' if dec.crc_valid else 'INVALID'})"
    )
    rows: list[list[str]] = []
    for idx, tag in enumerate(dec.tags):
      tid = str(tag.get("tag_id", "-"))
      kind = str(tag.get("kind", "raw"))
      tlen = f"{tag.get('length', 0)} B"
      summary_kv = " ".join(
          f"{k}={v}" for k, v in tag.items()
          if k not in {"kind", "tag_id", "length"}
      )
      rows.append([str(idx), tid, kind, tlen, summary_kv[:84]])
    click.echo("")
    print_table(["Idx", "TagID", "Kind", "Size", "Fields"], rows)

  if not dec.crc_valid:
    raise click.ClickException("CRC32 validation failed")


@grp_policy.command("diff")
@click.argument("yaml_a", type=click.Path(exists=True, path_type=Path))
@click.argument("yaml_b", type=click.Path(exists=True, path_type=Path))
def cmd_policy_diff(yaml_a: Path, yaml_b: Path) -> None:
  """Show structured field-level differences between two UPCI YAML policies."""
  def _load(p: Path) -> dict[str, Any]:
    raw = yaml.safe_load(p.read_text(encoding="utf-8"))
    ir = build_platform_ir(UpciPlatformPolicy.model_validate(raw))
    flat: dict[str, Any] = {
        "platform.name": ir.platform_name,
        "platform.revision": ir.revision,
        "platform.chassis": ir.chassis,
    }
    for s in ir.sockets:
      pfx = f"socket[{s.socket_id}]"
      if s.memory_policy is not None:
        mp = s.memory_policy
        flat[f"{pfx}.mem.channel_mask"] = f"0x{mp.channel_mask:02x}"
        flat[f"{pfx}.mem.max_speed_mtps"] = mp.max_speed_mtps
        flat[f"{pfx}.mem.ecc_required"] = mp.ecc_required
        flat[f"{pfx}.mem.interleave_enabled"] = mp.interleave_enabled
      for c in s.io_complexes:
        for sp in c.subports:
          pp = f"{pfx}.io[{c.complex_id}].port[{sp.port_index}]"
          flat[f"{pp}.name"] = sp.name
          flat[f"{pp}.enabled"] = sp.enabled
          flat[f"{pp}.bifurcation"] = f"{sp.bifurcation.value} (x{sp.lane_width})"
          flat[f"{pp}.max_link_speed"] = f"Gen{sp.max_link_speed.value}"
          flat[f"{pp}.slot_power_limit_mw"] = f"{sp.slot_power_limit_mw} mW"
          flat[f"{pp}.physical_slot_number"] = sp.physical_slot_number
          flat[f"{pp}.hotplug"] = sp.hotplug.value
          flat[f"{pp}.cxl_supported"] = sp.cxl_supported
          flat[f"{pp}.clocking"] = sp.clocking.domain.value
    for k, v in ir.vendor_extensions.items():
      flat[f"vendor_ext.{k}"] = json.dumps(v, sort_keys=True)
    return flat

  a_map = _load(yaml_a)
  b_map = _load(yaml_b)
  rows: list[list[str]] = []
  for key in sorted(set(a_map) | set(b_map)):
    va = str(a_map.get(key, "<absent>"))
    vb = str(b_map.get(key, "<absent>"))
    if va != vb:
      rows.append([key, va, vb])

  if not rows:
    click.echo("No semantic differences.")
    return
  print_table(["Field", yaml_a.name, yaml_b.name], rows)


@grp_policy.command("targets")
def cmd_policy_targets() -> None:
  """List registered UPCI compiler output plugins."""
  rows = [[tid, plugin.description] for tid, plugin in sorted(discover_plugins().items())]
  print_table(["Target", "Description"], rows)


@cli.command("bootstrap")
@click.option("--check", is_flag=True, help="Verify pinned third_party commits and patch presence without modifying trees.")
@click.option("--apply-patches", is_flag=True, help="Apply host-fw/*/patches/*.patch to clean upstream checkouts.")
@click.option("--only", "only_repos", multiple=True, help="Restrict bootstrap to specific repo name(s) from harness/upstream_manifest.yaml.")
def cmd_bootstrap(check: bool, apply_patches: bool, only_repos: tuple[str, ...]) -> None:
  """Fetch pinned upstream firmware/OS trees and verify or apply openSFI patches."""
  manifest_path = ROOT / "harness/upstream_manifest.yaml"
  if not manifest_path.exists():
    raise click.ClickException(f"Missing bootstrap manifest: {manifest_path}")
  manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8")) or {}
  repos = manifest.get("repos", [])
  wanted = set(only_repos)

  rows: list[list[str]] = []
  failures = 0
  for entry in repos:
    name = str(entry["name"])
    if wanted and name not in wanted:
      continue
    rel_path = Path(entry["path"])
    repo_dir = ROOT / rel_path
    pinned = str(entry["commit"])
    url = str(entry["url"])
    patches = [ROOT / p for p in entry.get("patches", [])]

    if not check and not (repo_dir / ".git").exists():
      repo_dir.parent.mkdir(parents=True, exist_ok=True)
      click.echo(f"[bootstrap] Cloning {name} from {url} ...")
      res = run_cmd(["git", "clone", "--no-checkout", url, str(repo_dir)], stream=True)
      if res.returncode != 0:
        raise click.ClickException(f"git clone failed for {name}")
      res = run_cmd(["git", "checkout", pinned], cwd=repo_dir, stream=True)
      if res.returncode != 0:
        raise click.ClickException(f"git checkout {pinned} failed for {name}")
      if entry.get("submodules"):
        run_cmd(["git", "submodule", "update", "--init", "--recursive", "--depth", "1"], cwd=repo_dir, stream=True)

    if not (repo_dir / ".git").exists():
      rows.append([name, "MISSING", pinned[:12], "-", f"{len(patches)} patch(es)"])
      failures += 1
      continue

    head_res = run_cmd(["git", "rev-parse", "HEAD"], cwd=repo_dir)
    head = head_res.stdout.strip() if head_res.returncode == 0 else "unknown"
    commit_ok = head == pinned

    patch_notes: list[str] = []
    for pfile in patches:
      if not pfile.exists():
        patch_notes.append(f"{pfile.name}:MISSING")
        failures += 1
        continue
      rev_chk = run_cmd(["git", "apply", "--reverse", "--check", str(pfile)], cwd=repo_dir)
      if rev_chk.returncode == 0:
        patch_notes.append(f"{pfile.name}:applied")
      elif apply_patches and not check:
        app = run_cmd(["git", "apply", str(pfile)], cwd=repo_dir)
        if app.returncode == 0:
          patch_notes.append(f"{pfile.name}:applied")
        else:
          patch_notes.append(f"{pfile.name}:CONFLICT")
          failures += 1
      else:
        fwd_chk = run_cmd(["git", "apply", "--check", str(pfile)], cwd=repo_dir)
        if fwd_chk.returncode == 0:
          patch_notes.append(f"{pfile.name}:pending")
        else:
          patch_notes.append(f"{pfile.name}:modified")

    if not check:
      ensure_repo_symlinks(name)

    status_str = "OK" if commit_ok else "DRIFT"
    if not commit_ok:
      failures += 1
    rows.append([
        name,
        status_str,
        head[:12],
        pinned[:12],
        ", ".join(patch_notes) if patch_notes else "none",
    ])

  print_table(["Repo", "State", "HEAD", "Pinned", "Patches"], rows)
  if failures:
    raise click.ClickException(f"Bootstrap check reported {failures} issue(s)")


@cli.command("footprint")
@click.option("--json", "as_json", is_flag=True, help="Print JSON report to stdout.")
@click.option("--write/--no-write", default=True, show_default=True,
              help="Write reports to build/reports/footprint.{md,json}.")
def cmd_footprint(as_json: bool, write: bool) -> None:
  """Report ELF/PE section footprints and measured QEMU boot telemetry."""
  rep = fp_mod.collect_report()
  md = fp_mod.render_markdown(rep)
  if write:
    out_dir = ROOT / "build/reports"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "footprint.json").write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
    (out_dir / "footprint.md").write_text(md, encoding="utf-8")
  if as_json:
    click.echo(json.dumps(rep, indent=2))
  else:
    click.echo(md)


if __name__ == "__main__":
  cli(prog_name="opensfi")
