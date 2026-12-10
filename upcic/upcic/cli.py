# Copyright 2026 Google LLC
# SPDX-License-Identifier: BSD-2-Clause-Patent

"""UPCI v0.2 Command Line Interface."""

import json
from pathlib import Path
import click
import yaml
from upcic.ir import IrValidationError, build_platform_ir
from upcic.models import UpciPlatformPolicy
from upcic.plugins import discover_plugins, load_target_descriptor
from upcic.wire import decode_wire_blob, sign_wire_blob, unwrap_signed_envelope


def load_policy_yaml(path: Path) -> UpciPlatformPolicy:
    with path.open("r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    return UpciPlatformPolicy.model_validate(raw)


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
def main() -> None:
    """OCP UPCI v0.2 Declarative Platform Configuration Compiler."""


@main.command("validate")
@click.option("-i", "--input", "input_path", required=True, type=click.Path(exists=True, path_type=Path))
def cmd_validate(input_path: Path) -> None:
    """Validate a UPCI v0.2 YAML policy against schema and physical lane rules."""
    try:
        policy = load_policy_yaml(input_path)
        ir = build_platform_ir(policy)
    except (Exception, IrValidationError) as exc:
        raise click.ClickException(str(exc)) from exc

    total_ports = sum(len(c.subports) for s in ir.sockets for c in s.io_complexes)
    click.echo(
        f"VALID: {ir.platform_name} (rev={ir.revision}, sockets={len(ir.sockets)}, "
        f"subports={total_ports}, vendor_ext={len(ir.vendor_extensions)})"
    )


@main.command("compile")
@click.option("-i", "--input", "input_path", required=True, type=click.Path(exists=True, path_type=Path))
@click.option("-t", "--target", "target_id", default="opensfi:wire", show_default=True)
@click.option("-m", "--target-map", "target_map", default=None, help="Silicon target descriptor name or YAML path")
@click.option("-o", "--output-dir", "output_dir", required=True, type=click.Path(path_type=Path))
def cmd_compile(input_path: Path, target_id: str, target_map: str | None, output_dir: Path) -> None:
    """Compile a UPCI v0.2 board YAML into wire blobs, static C fallbacks, or docs."""
    plugins = discover_plugins()
    if target_id not in plugins:
        raise click.ClickException(
            f"Unknown target '{target_id}'. Available: {', '.join(sorted(plugins))}"
        )

    try:
        policy = load_policy_yaml(input_path)
        ir = build_platform_ir(policy)
        tmap = load_target_descriptor(target_map)
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc

    output_dir.mkdir(parents=True, exist_ok=True)
    artifacts = plugins[target_id].generate(ir, target_map=tmap)
    for art in artifacts:
        dest = output_dir / art.filename
        if isinstance(art.content, bytes):
            dest.write_bytes(art.content)
        else:
            dest.write_text(art.content, encoding="utf-8")
        click.echo(f"WROTE: {dest} ({art.description})")


@main.command("inspect")
@click.argument("blob_path", type=click.Path(exists=True, path_type=Path))
def cmd_inspect(blob_path: Path) -> None:
    """Decode and verify CRC32 of a compiled UPCI v0.2 binary wire blob (raw or signed)."""
    raw = blob_path.read_bytes()
    try:
        env_meta, wire_bytes = unwrap_signed_envelope(raw)
        decoded = decode_wire_blob(wire_bytes)
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc

    payload: dict[str, object] = {
        "version": f"0x{decoded.version:08x}",
        "total_length": decoded.total_length,
        "crc32": f"0x{decoded.crc32:08x}",
        "crc_valid": decoded.crc_valid,
        "target_soc_id": f"0x{decoded.target_soc_id:08x}",
        "tag_count": decoded.tag_count,
        "flags": f"0x{decoded.flags:04x}",
        "tags": decoded.tags,
    }
    if env_meta is not None:
        payload["signed_envelope"] = env_meta
    click.echo(json.dumps(payload, indent=2))
    if not decoded.crc_valid:
        raise click.ClickException("CRC32 validation FAILED")


@main.command("sign")
@click.option("-i", "--input", "input_path", required=True, type=click.Path(exists=True, path_type=Path))
@click.option("-k", "--key", "key_path", required=True, type=click.Path(exists=True, path_type=Path))
@click.option("-o", "--output", "output_path", required=True, type=click.Path(path_type=Path))
@click.option("--key-id", default=1, show_default=True, type=int)
@click.option("--rollback", default=1, show_default=True, type=int)
def cmd_sign(input_path: Path, key_path: Path, output_path: Path, key_id: int, rollback: int) -> None:
    """Sign a compiled .upci.bin wire blob with Ed25519 into a .upci.sbin envelope."""
    raw = input_path.read_bytes()
    decoded = decode_wire_blob(raw)
    if not decoded.crc_valid:
        raise click.ClickException("Refusing to sign wire blob with invalid CRC32")
    signed = sign_wire_blob(raw, key_path, key_id=key_id, rollback_version=rollback)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(signed)
    click.echo(f"WROTE: {output_path} ({len(signed)} B, Ed25519 key_id={key_id} rollback={rollback})")


@main.command("list-targets")
def cmd_list_targets() -> None:
    """List built-in and entry-point registered UPCI compiler plugins."""
    for tid, plugin in sorted(discover_plugins().items()):
        click.echo(f"{tid:24s} {plugin.description}")
