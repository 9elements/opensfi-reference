# Copyright 2026 Google LLC
# SPDX-License-Identifier: BSD-2-Clause-Patent

"""UPCI v0.2 Canonical Binary Wire Format Codec (Byte-Exact with OpenSfiUpciWire.h)."""

import json
import struct
import subprocess
import tempfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from upcic.ir import PlatformIR
from upcic.models import GpioDirection, HotplugType

UPCI_WIRE_MAGIC = 0x55504349  # 'UPCI'
UPCI_WIRE_VERSION_2 = 0x00020000
UPCI_SIGNED_MAGIC = 0x53504355  # 'UCPS'
UPCI_SIGNED_VERSION_1 = 0x00010000
UPCI_SIGN_ALG_ED25519 = 1
SIGNED_HDR_PREFIX_FMT = "<IIIIII"  # 24 bytes signed header prefix
SIGNED_HDR_FMT = "<IIIIII64s"      # 88 bytes full signed header

UPCI_WIRE_TAG_PLATFORM_META = 0x0001
UPCI_WIRE_TAG_PCIE_PORT = 0x0002
UPCI_WIRE_TAG_MEMORY_POLICY = 0x0003
UPCI_WIRE_TAG_GPIO_PIN = 0x0004
UPCI_WIRE_TAG_RETIMER = 0x0005
UPCI_WIRE_TAG_I2C_ROUTE = 0x0006
UPCI_WIRE_TAG_SLOT_METADATA = 0x0007
UPCI_WIRE_TAG_CLOCK_POWER_PHY = 0x0008
UPCI_WIRE_TAG_BOARD_PERIPHERAL = 0x000A
UPCI_WIRE_TAG_VENDOR_EXT_BASE = 0x2000

UPCI_PERIPH_FLAG_ENABLED = 1 << 0
UPCI_PERIPH_FLAG_MMIO = 1 << 1
UPCI_PERIPH_FLAG_IO_PORT = 1 << 2
UPCI_PERIPH_FLAG_IRQ_ACTIVE_LOW = 1 << 3
UPCI_PERIPH_FLAG_IRQ_EDGE = 1 << 4

UPCI_WIRE_FLAG_STRICT_ENFORCE = 1 << 0
UPCI_WIRE_FLAG_FORCE_DEFAULTS = 1 << 1
UPCI_WIRE_FLAG_HAS_VENDOR_EXT = 1 << 2

UPCI_PORT_FLAG_ENABLED = 1 << 0
UPCI_PORT_FLAG_CXL_SUPPORTED = 1 << 1
UPCI_PORT_FLAG_HOTPLUG_BASIC = 1 << 2
UPCI_PORT_FLAG_HOTPLUG_MANAGED = 1 << 3

VENDOR_PCI_IDS = {
    "amd": 0x1022,
    "arm": 0x13B5,
    "intel": 0x8086,
    "qemu_q35": 0x8086,
    "qemu_sbsa": 0x13B5,
}

# Struct formats matching libopensfi/include/opensfi/OpenSfiUpciWire.h (#pragma pack(1))
HDR_FMT = "<IIIIIHH"           # 24 bytes
TAG_HDR_FMT = "<HHI"           # 8 bytes
META_FMT = "<HH32s16s"         # 52 bytes
PCIE_PORT_FMT = "<BBBBBBBBBBHI24s"  # 40 bytes
MEM_POLICY_FMT = "<BBHIII"     # 16 bytes
GPIO_FMT = "<BBBBHH24s"        # 32 bytes
RETIMER_FMT = "<BBBBBBH"       # 8 bytes
I2C_ROUTE_FMT = "<BBBBBBH8B"   # 16 bytes (4 hops * 2 bytes)
SLOT_META_FMT = "<BBBBB3s32s"  # 40 bytes
CLK_PWR_PHY_FMT = "<BBBBBBBBII"  # 16 bytes
BOARD_PERIPH_FMT = "<BBBBHHQIII12s32s24s"  # 96 bytes
VENDOR_EXT_HDR_FMT = "<HHI"    # 8 bytes


def _fixed_bytes(text: str, size: int) -> bytes:
    raw = text.encode("utf-8")[: size - 1]
    return raw.ljust(size, b"\x00")


def _append_tlv(buf: bytearray, tag_id: int, payload: bytes) -> None:
    buf.extend(struct.pack(TAG_HDR_FMT, tag_id, 0, len(payload)))
    buf.extend(payload)


def encode_wire_blob(ir: PlatformIR, target_soc_id: int = 0, flags: int = 0) -> bytes:
    tags_buf = bytearray()
    tag_count = 0

    # 1. Platform Metadata (0x0001)
    meta_payload = struct.pack(
        META_FMT,
        ir.revision & 0xFFFF,
        len(ir.sockets) & 0xFFFF,
        _fixed_bytes(ir.platform_name, 32),
        _fixed_bytes(ir.chassis, 16),
    )
    _append_tlv(tags_buf, UPCI_WIRE_TAG_PLATFORM_META, meta_payload)
    tag_count += 1

    # 2. Per-Socket Memory, PCIe Ports, Retimers, I2C, Slot Metadata, Clock/PHY, GPIOs
    for sock in ir.sockets:
        if sock.memory_policy is not None:
            mp = sock.memory_policy
            mp_flags = (1 if mp.ecc_required else 0) | (2 if mp.interleave_enabled else 0)
            mem_payload = struct.pack(
                MEM_POLICY_FMT,
                sock.socket_id & 0xFF,
                mp.channel_mask & 0xFF,
                mp.max_speed_mtps & 0xFFFF,
                mp.max_mem_limit_mb & 0xFFFFFFFF,
                mp_flags,
                0,
            )
            _append_tlv(tags_buf, UPCI_WIRE_TAG_MEMORY_POLICY, mem_payload)
            tag_count += 1

        for comp in sock.io_complexes:
            for sp in comp.subports:
                pflags = 0
                if sp.enabled:
                    pflags |= UPCI_PORT_FLAG_ENABLED
                if sp.cxl_supported:
                    pflags |= UPCI_PORT_FLAG_CXL_SUPPORTED
                if sp.hotplug == HotplugType.BASIC:
                    pflags |= UPCI_PORT_FLAG_HOTPLUG_BASIC
                elif sp.hotplug == HotplugType.MANAGED:
                    pflags |= UPCI_PORT_FLAG_HOTPLUG_MANAGED

                port_payload = struct.pack(
                    PCIE_PORT_FMT,
                    sp.socket_id & 0xFF,
                    sp.die_id & 0xFF,
                    sp.complex_id & 0xFF,
                    sp.port_index & 0xFF,
                    sp.start_lane & 0xFF,
                    sp.lane_width & 0xFF,
                    sp.bifurcation.wire_code & 0xFF,
                    sp.max_link_speed.value & 0xFF,
                    pflags & 0xFF,
                    sp.clocking.domain.wire_code & 0xFF,
                    sp.physical_slot_number & 0xFFFF,
                    sp.slot_power_limit_mw & 0xFFFFFFFF,
                    _fixed_bytes(sp.name, 24),
                )
                _append_tlv(tags_buf, UPCI_WIRE_TAG_PCIE_PORT, port_payload)
                tag_count += 1

                # Emit auxiliary physical tags once per physical port (subport_index == 0)
                if sp.subport_index == 0:
                    if sp.retimer_present:
                        ret_payload = struct.pack(
                            RETIMER_FMT,
                            sp.socket_id & 0xFF,
                            sp.complex_id & 0xFF,
                            sp.port_index & 0xFF,
                            sp.retimer_type.wire_code & 0xFF,
                            sp.retimer_i2c_bus & 0xFF,
                            sp.retimer_i2c_address & 0xFF,
                            0,
                        )
                        _append_tlv(tags_buf, UPCI_WIRE_TAG_RETIMER, ret_payload)
                        tag_count += 1

                    if sp.i2c_route is not None:
                        hops_flat = [0] * 8
                        for idx, h in enumerate(sp.i2c_route.hops[:4]):
                            hops_flat[idx * 2] = h.mux_address & 0xFF
                            hops_flat[idx * 2 + 1] = h.channel & 0xFF
                        i2c_payload = struct.pack(
                            I2C_ROUTE_FMT,
                            sp.socket_id & 0xFF,
                            sp.complex_id & 0xFF,
                            sp.port_index & 0xFF,
                            sp.i2c_route.host_bus & 0xFF,
                            len(sp.i2c_route.hops[:4]) & 0xFF,
                            sp.i2c_route.target_address & 0xFF,
                            0,
                            *hops_flat,
                        )
                        _append_tlv(tags_buf, UPCI_WIRE_TAG_I2C_ROUTE, i2c_payload)
                        tag_count += 1

                    if sp.slot_metadata.designation:
                        slot_payload = struct.pack(
                            SLOT_META_FMT,
                            sp.socket_id & 0xFF,
                            sp.complex_id & 0xFF,
                            sp.port_index & 0xFF,
                            sp.slot_metadata.form_factor.wire_code & 0xFF,
                            sp.slot_metadata.physical_location.wire_code & 0xFF,
                            b"\x00\x00\x00",
                            _fixed_bytes(sp.slot_metadata.designation, 32),
                        )
                        _append_tlv(tags_buf, UPCI_WIRE_TAG_SLOT_METADATA, slot_payload)
                        tag_count += 1

                    cpp_payload = struct.pack(
                        CLK_PWR_PHY_FMT,
                        sp.socket_id & 0xFF,
                        sp.complex_id & 0xFF,
                        sp.port_index & 0xFF,
                        sp.clocking.domain.wire_code & 0xFF,
                        sp.clocking.refclk_source_id & 0xFF,
                        sp.phy_tuning.loss_profile.wire_code & 0xFF,
                        sp.phy_tuning.tx_preset_root_port & 0xFF,
                        sp.phy_tuning.tx_preset_endpoint & 0xFF,
                        sp.power_sequence.power_on_to_perst_delay_ms & 0xFFFFFFFF,
                        sp.power_sequence.perst_deassert_settle_delay_ms & 0xFFFFFFFF,
                    )
                    _append_tlv(tags_buf, UPCI_WIRE_TAG_CLOCK_POWER_PHY, cpp_payload)
                    tag_count += 1

        for gpio in sock.gpios:
            gpio_payload = struct.pack(
                GPIO_FMT,
                gpio.socket_id & 0xFF,
                0 if gpio.direction == GpioDirection.IN else 1,
                gpio.active_level.value & 0xFF,
                gpio.interrupt.wire_code & 0xFF,
                gpio.pin_number & 0xFFFF,
                0,
                _fixed_bytes(gpio.name, 24),
            )
            _append_tlv(tags_buf, UPCI_WIRE_TAG_GPIO_PIN, gpio_payload)
            tag_count += 1

        for bp in sock.board_peripherals:
            bp_flags = 0
            if bp.enabled:
                bp_flags |= UPCI_PERIPH_FLAG_ENABLED
            if bp.mmio:
                bp_flags |= UPCI_PERIPH_FLAG_MMIO
            if bp.io_port:
                bp_flags |= UPCI_PERIPH_FLAG_IO_PORT
            if bp.irq_active_low:
                bp_flags |= UPCI_PERIPH_FLAG_IRQ_ACTIVE_LOW
            if bp.irq_edge:
                bp_flags |= UPCI_PERIPH_FLAG_IRQ_EDGE
            bp_payload = struct.pack(
                BOARD_PERIPH_FMT,
                bp.socket_id & 0xFF,
                bp.peripheral_type.wire_code & 0xFF,
                bp.bus_index & 0xFF,
                bp.bus_address & 0xFF,
                bp_flags & 0xFFFF,
                bp.instance_uid & 0xFFFF,
                bp.base_address & 0xFFFFFFFFFFFFFFFF,
                bp.address_length & 0xFFFFFFFF,
                bp.irq_gsi & 0xFFFFFFFF,
                bp.clock_freq_hz & 0xFFFFFFFF,
                _fixed_bytes(bp.acpi_hid, 12),
                _fixed_bytes(bp.compatible, 32),
                _fixed_bytes(bp.label, 24),
            )
            _append_tlv(tags_buf, UPCI_WIRE_TAG_BOARD_PERIPHERAL, bp_payload)
            tag_count += 1

    # 3. Tier 1 Vendor Extensions (0x2000+)
    if ir.vendor_extensions:
        flags |= UPCI_WIRE_FLAG_HAS_VENDOR_EXT
        for idx, (vendor_ns, ext_dict) in enumerate(sorted(ir.vendor_extensions.items())):
            pci_vid = 0
            for key, vid in VENDOR_PCI_IDS.items():
                if vendor_ns.startswith(key):
                    pci_vid = vid
                    break
            raw_ext = json.dumps(ext_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ext_payload = struct.pack(VENDOR_EXT_HDR_FMT, pci_vid, idx & 0xFFFF, len(raw_ext)) + raw_ext
            _append_tlv(tags_buf, UPCI_WIRE_TAG_VENDOR_EXT_BASE + idx, ext_payload)
            tag_count += 1

    hdr_size = struct.calcsize(HDR_FMT)
    total_len = hdr_size + len(tags_buf)
    crc32 = zlib.crc32(tags_buf) & 0xFFFFFFFF
    header = struct.pack(
        HDR_FMT,
        UPCI_WIRE_MAGIC,
        UPCI_WIRE_VERSION_2,
        total_len,
        crc32,
        target_soc_id & 0xFFFFFFFF,
        tag_count & 0xFFFF,
        flags & 0xFFFF,
    )
    return bytes(header + tags_buf)


@dataclass(frozen=True)
class DecodedWireBlob:
    version: int
    total_length: int
    crc32: int
    crc_valid: bool
    target_soc_id: int
    tag_count: int
    flags: int
    tags: list[dict[str, Any]]


def decode_wire_blob(blob: bytes) -> DecodedWireBlob:
    hdr_size = struct.calcsize(HDR_FMT)
    if len(blob) < hdr_size:
        raise ValueError(f"Blob too small ({len(blob)} < {hdr_size})")
    magic, version, total_len, crc32, soc_id, tag_count, flags = struct.unpack(
        HDR_FMT, blob[:hdr_size]
    )
    if magic != UPCI_WIRE_MAGIC:
        raise ValueError(f"Invalid UPCI magic: 0x{magic:08x}")
    if version != UPCI_WIRE_VERSION_2:
        raise ValueError(f"Unsupported UPCI version: 0x{version:08x}")
    if total_len > len(blob) or total_len < hdr_size:
        raise ValueError(f"Invalid TotalLength {total_len} for buffer size {len(blob)}")

    calc_crc = zlib.crc32(blob[hdr_size:total_len]) & 0xFFFFFFFF
    crc_valid = calc_crc == crc32

    tags: list[dict[str, Any]] = []
    offset = hdr_size
    tag_hdr_size = struct.calcsize(TAG_HDR_FMT)
    for _ in range(tag_count):
        if offset + tag_hdr_size > total_len:
            raise ValueError("Truncated TLV tag header")
        tag_id, _res, length = struct.unpack(TAG_HDR_FMT, blob[offset : offset + tag_hdr_size])
        offset += tag_hdr_size
        if offset + length > total_len:
            raise ValueError("Truncated TLV payload")
        payload = blob[offset : offset + length]
        offset += length

        entry: dict[str, Any] = {"tag_id": f"0x{tag_id:04x}", "length": length}
        if tag_id == UPCI_WIRE_TAG_PLATFORM_META and length == struct.calcsize(META_FMT):
            rev, socks, bname, chassis = struct.unpack(META_FMT, payload)
            entry.update({
                "kind": "platform_meta",
                "board_name": bname.split(b"\x00", 1)[0].decode("utf-8", errors="replace"),
                "revision": rev,
                "sockets": socks,
                "chassis": chassis.split(b"\x00", 1)[0].decode("utf-8", errors="replace"),
            })
        elif tag_id == UPCI_WIRE_TAG_PCIE_PORT and length == struct.calcsize(PCIE_PORT_FMT):
            s, d, c, p, sl, lw, bif, gen, pf, clk, slotno, pmw, pname = struct.unpack(
                PCIE_PORT_FMT, payload
            )
            entry.update({
                "kind": "pcie_port",
                "socket": s,
                "die": d,
                "complex": c,
                "port": p,
                "start_lane": sl,
                "lane_width": lw,
                "max_gen": gen,
                "enabled": bool(pf & UPCI_PORT_FLAG_ENABLED),
                "slot_power_mw": pmw,
                "physical_slot": slotno,
                "name": pname.split(b"\x00", 1)[0].decode("utf-8", errors="replace"),
            })
        elif tag_id == UPCI_WIRE_TAG_MEMORY_POLICY and length == struct.calcsize(MEM_POLICY_FMT):
            s, cm, spd, lim, mf, _ = struct.unpack(MEM_POLICY_FMT, payload)
            entry.update({
                "kind": "memory_policy",
                "socket": s,
                "channel_mask": f"0x{cm:02x}",
                "max_speed_mtps": spd,
                "max_mem_limit_mb": lim,
            })
        elif tag_id == UPCI_WIRE_TAG_SLOT_METADATA and length == struct.calcsize(SLOT_META_FMT):
            s, c, p, ff, loc, _pad, desig = struct.unpack(SLOT_META_FMT, payload)
            entry.update({
                "kind": "slot_metadata",
                "socket": s,
                "complex": c,
                "port": p,
                "form_factor": ff,
                "location": loc,
                "designation": desig.split(b"\x00", 1)[0].decode("utf-8", errors="replace"),
            })
        elif tag_id == UPCI_WIRE_TAG_CLOCK_POWER_PHY and length == struct.calcsize(CLK_PWR_PHY_FMT):
            s, c, p, clk, ref_id, loss, tx_rp, tx_ep, pwr_ms, perst_ms = struct.unpack(
                CLK_PWR_PHY_FMT, payload
            )
            entry.update({
                "kind": "clock_power_phy",
                "socket": s,
                "complex": c,
                "port": p,
                "clk_domain": clk,
                "refclk_id": ref_id,
                "perst_ms": pwr_ms,
            })
        elif tag_id == UPCI_WIRE_TAG_GPIO_PIN and length == struct.calcsize(GPIO_FMT):
            s, direction, active, irq, pin, _r, gname = struct.unpack(GPIO_FMT, payload)
            entry.update({
                "kind": "gpio_pin",
                "socket": s,
                "dir": "out" if direction else "in",
                "pin": pin,
                "name": gname.split(b"\x00", 1)[0].decode("utf-8", errors="replace"),
            })
        elif tag_id == UPCI_WIRE_TAG_RETIMER and length == struct.calcsize(RETIMER_FMT):
            s, c, p, rtype, i2c_b, addr, _r = struct.unpack(RETIMER_FMT, payload)
            entry.update({
                "kind": "retimer",
                "socket": s,
                "complex": c,
                "port": p,
                "i2c_bus": i2c_b,
                "addr": f"0x{addr:02x}",
            })
        elif tag_id == UPCI_WIRE_TAG_I2C_ROUTE and length == struct.calcsize(I2C_ROUTE_FMT):
            vals = struct.unpack(I2C_ROUTE_FMT, payload)
            entry.update({
                "kind": "i2c_route",
                "socket": vals[0],
                "complex": vals[1],
                "port": vals[2],
                "host_bus": vals[3],
                "hops": vals[4],
                "target": f"0x{vals[5]:02x}",
            })
        elif tag_id == UPCI_WIRE_TAG_BOARD_PERIPHERAL and length == struct.calcsize(BOARD_PERIPH_FMT):
            s, ptype, bidx, baddr, pflags, uid, base, alen, irq, clk, hid, compat, lbl = struct.unpack(
                BOARD_PERIPH_FMT, payload
            )
            type_names = {
                1: "uart",
                2: "i2c_controller",
                3: "i2c_device",
                4: "gpio_controller",
                5: "spi_controller",
            }
            entry.update({
                "kind": "board_peripheral",
                "socket": s,
                "type": type_names.get(ptype, f"type_{ptype}"),
                "uid": uid,
                "bus_index": bidx,
                "bus_addr": f"0x{baddr:02x}",
                "base_addr": f"0x{base:x}",
                "irq": irq,
                "hid": hid.split(b"\x00", 1)[0].decode("utf-8", errors="replace"),
                "compatible": compat.split(b"\x00", 1)[0].decode("utf-8", errors="replace"),
                "label": lbl.split(b"\x00", 1)[0].decode("utf-8", errors="replace"),
            })
        elif tag_id >= UPCI_WIRE_TAG_VENDOR_EXT_BASE:
            vid, sub, dlen = struct.unpack(VENDOR_EXT_HDR_FMT, payload[:8])
            entry.update({
                "kind": "vendor_extension",
                "pci_vendor_id": f"0x{vid:04x}",
                "subtype": sub,
                "data_length": dlen,
            })
        tags.append(entry)

    return DecodedWireBlob(
        version=version,
        total_length=total_len,
        crc32=crc32,
        crc_valid=crc_valid,
        target_soc_id=soc_id,
        tag_count=tag_count,
        flags=flags,
        tags=tags,
    )


def sign_wire_blob(
    wire_blob: bytes,
    private_key_pem: Path,
    key_id: int = 1,
    rollback_version: int = 1,
) -> bytes:
    """Wrap a UPCI_BLOB in a UPCI_SIGNED_HEADER ('UCPS') with an Ed25519 signature."""
    prefix = struct.pack(
        SIGNED_HDR_PREFIX_FMT,
        UPCI_SIGNED_MAGIC,
        UPCI_SIGNED_VERSION_1,
        UPCI_SIGN_ALG_ED25519,
        key_id & 0xFFFFFFFF,
        rollback_version & 0xFFFFFFFF,
        len(wire_blob) & 0xFFFFFFFF,
    )
    to_sign = prefix + wire_blob
    with tempfile.TemporaryDirectory() as tmpdir:
        msg_path = Path(tmpdir) / "msg.bin"
        sig_path = Path(tmpdir) / "sig.bin"
        msg_path.write_bytes(to_sign)
        subprocess.run(
            [
                "openssl", "pkeyutl", "-sign",
                "-inkey", str(private_key_pem),
                "-rawin",
                "-in", str(msg_path),
                "-out", str(sig_path),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        sig = sig_path.read_bytes()
    if len(sig) != 64:
        raise ValueError(f"Expected 64-byte Ed25519 signature, got {len(sig)}")
    return prefix + sig + wire_blob


def unwrap_signed_envelope(blob: bytes) -> tuple[dict[str, Any] | None, bytes]:
    """If blob starts with 'UCPS', return (envelope_meta, inner_wire_blob)."""
    if len(blob) >= 4 and struct.unpack("<I", blob[:4])[0] == UPCI_SIGNED_MAGIC:
        hdr_size = struct.calcsize(SIGNED_HDR_FMT)
        if len(blob) < hdr_size:
            raise ValueError("Truncated UPCI signed envelope header")
        magic, ver, alg, key_id, rollback, plen, sig = struct.unpack(
            SIGNED_HDR_FMT, blob[:hdr_size]
        )
        if ver != UPCI_SIGNED_VERSION_1:
            raise ValueError(f"Unsupported signed envelope version: 0x{ver:08x}")
        if hdr_size + plen > len(blob):
            raise ValueError("Truncated UPCI signed payload")
        meta = {
            "signed": True,
            "envelope_version": f"0x{ver:08x}",
            "algorithm": "Ed25519" if alg == UPCI_SIGN_ALG_ED25519 else f"alg_{alg}",
            "key_id": key_id,
            "rollback_version": rollback,
            "payload_length": plen,
            "signature_hex": sig.hex()[:32] + "...",
        }
        return meta, blob[hdr_size : hdr_size + plen]
    return None, blob
