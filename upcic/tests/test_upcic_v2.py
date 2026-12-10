# Copyright 2026 Google LLC
# SPDX-License-Identifier: BSD-2-Clause-Patent

"""Deterministic unit tests & C-parser cross-check for upcic v0.2."""

import ctypes
from pathlib import Path
import subprocess
from click.testing import CliRunner
import pytest
from upcic.cli import load_policy_yaml, main
from upcic.ir import IrValidationError, build_platform_ir
from upcic.models import UpciPlatformPolicy
from upcic.wire import decode_wire_blob, encode_wire_blob

BOARDS_DIR = Path(__file__).resolve().parent.parent / "boards"
LIBOPENSFI_ROOT = Path(__file__).resolve().parent.parent.parent / "libopensfi"


@pytest.mark.parametrize(
    "yaml_name",
    [
        "qemu_q35_baseline.yaml",
        "qemu_q35_alt_policy.yaml",
        "qemu_sbsa_server.yaml",
        "ocp_dcmhs_2s_ref.yaml",
    ],
)
def test_reference_boards_roundtrip_and_cli(yaml_name: str, tmp_path: Path) -> None:
    path = BOARDS_DIR / yaml_name
    policy = load_policy_yaml(path)
    ir = build_platform_ir(policy)
    blob = encode_wire_blob(ir)
    decoded = decode_wire_blob(blob)
    assert decoded.crc_valid is True
    assert decoded.tag_count >= 2
    assert decoded.total_length == len(blob)

    runner = CliRunner()
    res = runner.invoke(main, ["validate", "-i", str(path)])
    assert res.exit_code == 0, res.output

    res_cmp = runner.invoke(main, ["compile", "-i", str(path), "-t", "opensfi:wire", "-o", str(tmp_path)])
    assert res_cmp.exit_code == 0, res_cmp.output
    bin_path = tmp_path / f"{ir.platform_name}.upci.bin"
    assert bin_path.is_file()

    res_ins = runner.invoke(main, ["inspect", str(bin_path)])
    assert res_ins.exit_code == 0, res_ins.output


def test_lane_overlap_and_overallocation_rejected() -> None:
    bad_overlap = UpciPlatformPolicy.model_validate({
        "schema_version": "upci.v2",
        "platform": {"name": "bad-overlap"},
        "sockets": [{
            "socket_id": 0,
            "io_complexes": [{
                "complex_id": 0,
                "total_lanes": 16,
                "ports": [
                    {"port_index": 0, "bifurcation": "x8", "start_lane": 0},
                    {"port_index": 1, "bifurcation": "x8", "start_lane": 4},
                ],
            }],
        }],
    })
    with pytest.raises(IrValidationError, match="lane overlap"):
        build_platform_ir(bad_overlap)

    bad_overflow = UpciPlatformPolicy.model_validate({
        "schema_version": "upci.v2",
        "platform": {"name": "bad-overflow"},
        "sockets": [{
            "socket_id": 0,
            "io_complexes": [{
                "complex_id": 0,
                "total_lanes": 16,
                "ports": [
                    {"port_index": 0, "bifurcation": "x8x8"},
                    {"port_index": 1, "bifurcation": "x4"},
                ],
            }],
        }],
    })
    with pytest.raises(IrValidationError, match="exceed complex total_lanes"):
        build_platform_ir(bad_overflow)


def test_corrupted_crc_rejected_by_decoder() -> None:
    ir = build_platform_ir(load_policy_yaml(BOARDS_DIR / "qemu_q35_baseline.yaml"))
    blob = bytearray(encode_wire_blob(ir))
    blob[-1] ^= 0xAA
    decoded = decode_wire_blob(bytes(blob))
    assert decoded.crc_valid is False


def test_python_wire_blob_validated_by_c_libopensfi(tmp_path: Path) -> None:
    """Cross-language ABI verification: Python encoder + Ed25519 signer -> C libopensfi."""
    from upcic.wire import sign_wire_blob

    so_path = tmp_path / "libupci_wire_check.so"
    subprocess.run(
        [
            "gcc",
            "-shared",
            "-fPIC",
            "-O2",
            f"-I{LIBOPENSFI_ROOT / 'include'}",
            str(LIBOPENSFI_ROOT / "src/common/UpciWire.c"),
            str(LIBOPENSFI_ROOT / "src/common/SfiCrypto.c"),
            "-o",
            str(so_path),
        ],
        check=True,
    )
    lib = ctypes.CDLL(str(so_path))
    lib.UpciWireValidate.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    lib.UpciWireValidate.restype = ctypes.c_uint64

    class UpciKeyEntry(ctypes.Structure):
        _fields_ = [
            ("KeyID", ctypes.c_uint32),
            ("Flags", ctypes.c_uint32),
            ("Ed25519PubKey", ctypes.c_void_p),
        ]

    class UpciVerifyPolicy(ctypes.Structure):
        _fields_ = [
            ("Ed25519PubKey", ctypes.c_void_p),
            ("MinRollbackVersion", ctypes.c_uint32),
            ("RequireSignature", ctypes.c_bool),
            ("RotPreVerified", ctypes.c_bool),
            ("CustomVerifier", ctypes.c_void_p),
            ("Keyring", ctypes.c_void_p),
            ("KeyringCount", ctypes.c_size_t),
            ("RejectReasonOut", ctypes.c_void_p),
            ("VerifiedKeyIDOut", ctypes.c_void_p),
            ("RollbackStore", ctypes.c_void_p),
            ("EffectiveFloorOut", ctypes.c_void_p),
            ("NvStoreActiveOut", ctypes.c_void_p),
        ]

    lib.UpciWireUnwrapAndValidate.argtypes = [
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(UpciVerifyPolicy),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_size_t),
        ctypes.POINTER(ctypes.c_bool),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.UpciWireUnwrapAndValidate.restype = ctypes.c_uint64

    demo_pem = BOARDS_DIR.parent / "keys/opensfi_demo_ed25519.pem"
    pub_der = subprocess.check_output(["openssl", "pkey", "-in", str(demo_pem), "-pubout", "-outform", "DER"])
    pub_raw = pub_der[12:]
    pub_buf = ctypes.create_string_buffer(pub_raw, 32)

    for yaml_path in sorted(BOARDS_DIR.glob("*.yaml")):
        blob = encode_wire_blob(build_platform_ir(load_policy_yaml(yaml_path)))
        buf = ctypes.create_string_buffer(blob, len(blob))
        assert lib.UpciWireValidate(buf, len(blob)) == 0, f"C validator rejected {yaml_path.name}"

        # Corrupt 1 byte -> C validator must return SFI_STATUS_CHECKSUM_MISMATCH
        bad = bytearray(blob)
        bad[-1] ^= 0x01
        bad_buf = ctypes.create_string_buffer(bytes(bad), len(bad))
        assert lib.UpciWireValidate(bad_buf, len(bad)) != 0

        # Sign with OpenSSL Ed25519 -> C freestanding Ed25519 verifier must accept
        signed = sign_wire_blob(blob, demo_pem, key_id=1, rollback_version=3)
        sbuf = ctypes.create_string_buffer(signed, len(signed))
        pol = UpciVerifyPolicy(ctypes.addressof(pub_buf), 2, True, False, None, None, 0, None, None, None, None, None)
        out_ptr = ctypes.c_void_p()
        out_len = ctypes.c_size_t()
        out_auth = ctypes.c_bool()
        out_rb = ctypes.c_uint32()
        rc = lib.UpciWireUnwrapAndValidate(
            sbuf, len(signed), ctypes.byref(pol),
            ctypes.byref(out_ptr), ctypes.byref(out_len),
            ctypes.byref(out_auth), ctypes.byref(out_rb),
        )
        assert rc == 0 and out_auth.value is True and out_rb.value == 3 and out_len.value == len(blob)

        # Tamper 1 signature byte -> C verifier must fail closed
        bad_sig = bytearray(signed)
        bad_sig[30] ^= 0x80
        bad_sbuf = ctypes.create_string_buffer(bytes(bad_sig), len(bad_sig))
        assert lib.UpciWireUnwrapAndValidate(
            bad_sbuf, len(bad_sig), ctypes.byref(pol),
            ctypes.byref(out_ptr), ctypes.byref(out_len),
            ctypes.byref(out_auth), ctypes.byref(out_rb),
        ) != 0

        # Anti-rollback rejection (floor=4 > blob=3)
        pol.MinRollbackVersion = 4
        assert lib.UpciWireUnwrapAndValidate(
            sbuf, len(signed), ctypes.byref(pol),
            ctypes.byref(out_ptr), ctypes.byref(out_len),
            ctypes.byref(out_auth), ctypes.byref(out_rb),
        ) != 0


def test_board_peripherals_wire_and_validation() -> None:
    """Verify Tier 0 board_peripherals (0x000A) + Tier 1 vendor_extensions round-trip and validation."""
    from upcic.models import BoardPeripheralConfig, BoardPeripheralType, UpciPlatformPolicy

    for name in ("qemu_q35_alt_policy.yaml", "qemu_sbsa_alt_policy.yaml"):
        ir = build_platform_ir(load_policy_yaml(BOARDS_DIR / name))
        blob = encode_wire_blob(ir)
        decoded = decode_wire_blob(blob)
        assert decoded.crc_valid
        periphs = [t for t in decoded.tags if t.get("kind") == "board_peripheral"]
        gpios = [t for t in decoded.tags if t.get("kind") == "gpio_pin"]
        vexts = [t for t in decoded.tags if t.get("kind") == "vendor_extension"]
        assert len(periphs) == 3
        assert len(gpios) == 2
        assert len(vexts) == 1
        assert any(p["label"] == "INLET_TEMP_0" and p["bus_addr"] == "0x48" for p in periphs)

    # Rejection: I2C device with bus_address == 0
    bad_i2c = UpciPlatformPolicy(
        platform={"name": "bad-i2c"},
        sockets=[{
            "socket_id": 0,
            "board_peripherals": [{
                "type": "i2c_device",
                "label": "BAD_SENSOR",
                "bus_address": 0,
            }],
        }],
    )
    with pytest.raises(IrValidationError, match="non-zero 7-bit bus_address"):
        build_platform_ir(bad_i2c)

    # Rejection: duplicate (type, instance_uid)
    dup_uid = UpciPlatformPolicy(
        platform={"name": "dup-uid"},
        sockets=[{
            "socket_id": 0,
            "board_peripherals": [
                {"type": "uart", "label": "UART_A", "instance_uid": 0},
                {"type": "uart", "label": "UART_B", "instance_uid": 0},
            ],
        }],
    )
    with pytest.raises(IrValidationError, match="Duplicate peripheral"):
        build_platform_ir(dup_uid)

    # Rejection: both mmio and io_port set
    both_io = UpciPlatformPolicy(
        platform={"name": "both-io"},
        sockets=[{
            "socket_id": 0,
            "board_peripherals": [{
                "type": "uart",
                "label": "UART_BAD",
                "mmio": True,
                "io_port": True,
            }],
        }],
    )
    with pytest.raises(IrValidationError, match="cannot be both mmio and io_port"):
        build_platform_ir(both_io)
