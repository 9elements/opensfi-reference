#!/usr/bin/env bash
# Copyright 2026 Google LLC
# SPDX-License-Identifier: BSD-2-Clause-Patent
#
# Launch Arm Neoverse RD-V3 FVP (RD-INFRA-2024.12.20) with an optional
# signed UPCI policy preloaded into AP Shared SRAM (0x00030000).

set -euo pipefail

FVP_BIN="${FVP_BIN:-FVP_RD_V3}"
OUTDIR="${RDV3_OUTDIR:-./rdv3-ws/output/rdv3/rdv3}"
PCIE_DIR="${RDV3_PCIE_DIR:-./model-scripts/rdinfra/platforms/rdv3}"
ESP_IMG="${RDV3_ESP_IMG:-./rdv3_esp.img}"

LOG_DIR=""
POLICY_BIN=""
TIMEOUT_SEC=360

while [[ $# -gt 0 ]]; do
  case "$1" in
    --fvp-bin) FVP_BIN="$2"; shift 2 ;;
    --outdir) OUTDIR="$2"; shift 2 ;;
    --pcie-dir) PCIE_DIR="$2"; shift 2 ;;
    --esp) ESP_IMG="$2"; shift 2 ;;
    --log-dir) LOG_DIR="$2"; shift 2 ;;
    --policy) POLICY_BIN="$2"; shift 2 ;;
    --timeout) TIMEOUT_SEC="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: $0 --log-dir <dir> [--policy <upci.sbin>] [--fvp-bin <path>] [--outdir <dir>] [--pcie-dir <dir>] [--esp <img_path>] [--timeout <sec>]"
      exit 0
      ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$LOG_DIR" ]]; then
  echo "Usage: $0 --log-dir <dir> [--policy <upci.sbin>] [--timeout <sec>]" >&2
  exit 2
fi

mkdir -p "$LOG_DIR"
rm -f "$LOG_DIR"/*.log "$LOG_DIR"/nor1_flash.img "$LOG_DIR"/nor2_flash.img
truncate -s 64M "$LOG_DIR/nor1_flash.img"
truncate -s 64M "$LOG_DIR/nor2_flash.img"

EXTRA_ARGS=()
if [[ -n "$POLICY_BIN" ]]; then
  # Preload signed UPCI policy into AP Shared SRAM at AP phys 0x00030000 (SCP ATU 0x70030000)
  EXTRA_ARGS+=(--data "css.ap_periph.arsm_sram=${POLICY_BIN}@0x30000")
fi

# Make a writable copy of ESP so UEFI shell / Linux never mutates the shared image
cp "$ESP_IMG" "$LOG_DIR/esp.img"

set +e
timeout "${TIMEOUT_SEC}" "${FVP_BIN}" \
  -C css.sysctrl.rse.rom.raw_image="${OUTDIR}/tf_m_rom.bin" \
  --data "css.sysctrl.rse.cpu=${OUTDIR}/tf_m_flash.bin@0xB0000000" \
  --data "css.sysctrl.rse.cpu=${OUTDIR}/tf_m_vm0_0.bin@0x31000400" \
  --data "css.sysctrl.rse.cpu=${OUTDIR}/tf_m_vm1_0.bin@0x31080000" \
  -C ros.board.flashloader0.fname="${OUTDIR}/fip-uefi.bin" \
  -C ros.board.flashloader1.fname="${LOG_DIR}/nor1_flash.img" \
  -C ros.board.flashloader1.fnameWrite="${LOG_DIR}/nor1_flash.img" \
  -C ros.board.flashloader2.fname="${LOG_DIR}/nor2_flash.img" \
  -C ros.board.flashloader2.fnameWrite="${LOG_DIR}/nor2_flash.img" \
  -C ros.board.virtioblockdevice.image_path="${LOG_DIR}/esp.img" \
  -C ros.disable_visualisation=true \
  -C css.sysctrl.terminal_rse_uart.start_telnet=0 \
  -C css.sysctrl.scp.terminal_uart_scp.start_telnet=0 \
  -C css.sysctrl.scp.terminal_uart_lcp.start_telnet=0 \
  -C css.sysctrl.mcp.terminal_uart_mcp.start_telnet=0 \
  -C css.ap_periph.terminal_sec_uart.start_telnet=0 \
  -C css.ap_periph.terminal_ns_uart0.start_telnet=0 \
  -C css.ap_periph.terminal_ns_uart1.start_telnet=0 \
  -C css.sysctrl.rse_uart.out_file="${LOG_DIR}/rse.log" \
  -C css.sysctrl.rse_uart.unbuffered_output=1 \
  -C css.sysctrl.rse_uart.uart_enable=true \
  -C css.sysctrl.scp.pl011_uart_scp.out_file="${LOG_DIR}/scp.log" \
  -C css.sysctrl.scp.pl011_uart_scp.unbuffered_output=1 \
  -C css.sysctrl.scp.pl011_uart_scp.uart_enable=true \
  -C css.sysctrl.scp.pl011_uart_lcp.baud_rate=115200 \
  -C css.sysctrl.scp.pl011_uart_lcp.uart_enable=1 \
  -C css.sysctrl.scp.pl011_uart_lcp.clock_rate=24000000 \
  -C css.sysctrl.scp.pl011_uart_lcp.shutdown_on_eot=1 \
  -C css.sysctrl.scp.pl011_uart_lcp.unbuffered_output=1 \
  -C css.sysctrl.scp.pl011_uart_lcp.out_file="${LOG_DIR}/lcp.log" \
  -C css.sysctrl.mcp.pl011_uart_mcp.out_file="${LOG_DIR}/mcp.log" \
  -C css.sysctrl.mcp.pl011_uart_mcp.unbuffered_output=1 \
  -C css.sysctrl.mcp.pl011_uart_mcp.uart_enable=true \
  -C css.sysctrl.mcp.pl011_uart_mcp.shutdown_tag="shutting" \
  -C css.ap_periph.sec_uart.out_file="${LOG_DIR}/ap_sec.log" \
  -C css.ap_periph.sec_uart.unbuffered_output=1 \
  -C css.ap_periph.sec_uart.uart_enable=true \
  -C css.ap_periph.ns_uart0.out_file="${LOG_DIR}/ap_ns.log" \
  -C css.ap_periph.ns_uart0.unbuffered_output=1 \
  -C css.ap_periph.ns_uart0.uart_enable=true \
  -C css.ap_periph.ns_uart0.shutdown_tag="reboot: Power down" \
  -C css.ap_periph.ns_uart1.out_file="${LOG_DIR}/ap_rmm.log" \
  -C css.ap_periph.ns_uart1.unbuffered_output=1 \
  -C css.ap_periph.ns_uart1.uart_enable=true \
  -C css.sysctrl.rse.DISABLE_GATING=true \
  -C css.sysctrl.HAS_RSE_CPU_PRIVATE_REGION=1 \
  -C css.gic_distributor.ITS-device-bits=20 \
  -C pcie_group_0.pcie4.hierarchy_file_name="<default>" \
  -C pcie_group_0.pcie4.pcie_rc.ahci0.endpoint.ats_supported=true \
  -C pcie_group_1.pcie4.hierarchy_file_name="${PCIE_DIR}/example_pcie_hierarchy_1.json" \
  -C pcie_group_2.pcie4.hierarchy_file_name="${PCIE_DIR}/example_pcie_hierarchy_2.json" \
  -C pcie_group_3.pcie4.hierarchy_file_name="${PCIE_DIR}/example_pcie_hierarchy_3.json" \
  -C css.sysctrl.rse.intchecker.ICBC_RESET_VALUE=0x0000011B \
  -C css.sysctrl.rse.CMU4_NUM_DB_CH=5 \
  -C css.sysctrl.scp.ap2scp_mhu_s.NUM_DB_CH=6 \
  -C css.sysctrl.scp.scp2ap_mhu_s.NUM_DB_CH=6 \
  -C css.sysctrl.rse.CMU0_NUM_DB_CH=16 \
  "${EXTRA_ARGS[@]}" \
  > "${LOG_DIR}/fvp_stdout.log" 2>&1
RC=$?
set -e
rm -f "$LOG_DIR/esp.img" "$LOG_DIR/nor1_flash.img" "$LOG_DIR/nor2_flash.img"
echo "FVP exited with rc=$RC"
ls -lh "$LOG_DIR"/*.log
exit $RC
