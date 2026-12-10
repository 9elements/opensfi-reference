# Copyright 2026 Google LLC
# SPDX-License-Identifier: BSD-2-Clause-Patent

"""Canonical Hardware Intermediate Representation (IR) & Physical Validation."""

from dataclasses import dataclass, field
from typing import Any
from upcic.models import (
    BifurcationMode,
    BoardPeripheralType,
    ClockingConfig,
    GpioDirection,
    GpioLevel,
    HotplugType,
    I2cRoute,
    InterruptTrigger,
    MemoryPolicyConfig,
    PcieGen,
    PhyTuningConfig,
    PowerSequenceTiming,
    RetimerType,
    SlotMetadata,
    UpciPlatformPolicy,
)


class IrValidationError(Exception):
    """Raised when physical topology constraints are violated."""


@dataclass(frozen=True)
class SubportIR:
    socket_id: int
    die_id: int
    complex_id: int
    port_index: int
    subport_index: int
    name: str
    enabled: bool
    bifurcation: BifurcationMode
    start_lane: int
    lane_width: int
    max_link_speed: PcieGen
    slot_power_limit_mw: int
    physical_slot_number: int
    hotplug: HotplugType
    cxl_supported: bool
    clocking: ClockingConfig
    power_sequence: PowerSequenceTiming
    phy_tuning: PhyTuningConfig
    slot_metadata: SlotMetadata
    retimer_present: bool
    retimer_type: RetimerType
    retimer_i2c_bus: int
    retimer_i2c_address: int
    i2c_route: I2cRoute | None


@dataclass(frozen=True)
class IoComplexIR:
    complex_id: int
    die_id: int
    total_lanes: int
    subports: list[SubportIR] = field(default_factory=list)


@dataclass(frozen=True)
class GpioPinIR:
    socket_id: int
    pin_number: int
    name: str
    group_name: str
    direction: GpioDirection
    active_level: GpioLevel
    interrupt: InterruptTrigger


@dataclass(frozen=True)
class BoardPeripheralIR:
    socket_id: int
    peripheral_type: BoardPeripheralType
    label: str
    enabled: bool
    instance_uid: int
    bus_index: int
    bus_address: int
    mmio: bool
    io_port: bool
    base_address: int
    address_length: int
    irq_gsi: int
    irq_active_low: bool
    irq_edge: bool
    clock_freq_hz: int
    acpi_hid: str
    compatible: str


@dataclass(frozen=True)
class SocketIR:
    socket_id: int
    memory_policy: MemoryPolicyConfig | None
    io_complexes: list[IoComplexIR] = field(default_factory=list)
    gpios: list[GpioPinIR] = field(default_factory=list)
    board_peripherals: list[BoardPeripheralIR] = field(default_factory=list)


@dataclass(frozen=True)
class PlatformIR:
    schema_version: str
    platform_name: str
    revision: int
    vendor: str
    chassis: str
    description: str
    sockets: list[SocketIR] = field(default_factory=list)
    vendor_extensions: dict[str, dict[str, Any]] = field(default_factory=dict)


def build_platform_ir(policy: UpciPlatformPolicy) -> PlatformIR:
    if policy.schema_version != "upci.v2":
        raise IrValidationError(
            f"Unsupported schema_version '{policy.schema_version}'; expected 'upci.v2'"
        )

    seen_sockets: set[int] = set()
    sockets_ir: list[SocketIR] = []

    for sock in policy.sockets:
        if sock.socket_id in seen_sockets:
            raise IrValidationError(f"Duplicate socket_id: {sock.socket_id}")
        seen_sockets.add(sock.socket_id)

        seen_complexes: set[int] = set()
        complexes_ir: list[IoComplexIR] = []

        for comp in sock.io_complexes:
            if comp.complex_id in seen_complexes:
                raise IrValidationError(
                    f"Socket {sock.socket_id}: Duplicate complex_id {comp.complex_id}"
                )
            seen_complexes.add(comp.complex_id)

            used_lanes: set[int] = set()
            seen_ports: set[int] = set()
            subports_ir: list[SubportIR] = []
            cursor_lane = 0

            for port in comp.ports:
                if port.port_index in seen_ports:
                    raise IrValidationError(
                        f"Socket {sock.socket_id}, Complex {comp.complex_id}: "
                        f"Duplicate port_index {port.port_index}"
                    )
                seen_ports.add(port.port_index)

                base_lane = port.start_lane if port.start_lane is not None else cursor_lane
                sub_widths = port.bifurcation.subport_widths
                lane_cursor = base_lane

                for sub_idx, width in enumerate(sub_widths):
                    end_lane = lane_cursor + width - 1
                    if end_lane >= comp.total_lanes:
                        raise IrValidationError(
                            f"Socket {sock.socket_id}, Complex {comp.complex_id}, "
                            f"Port {port.port_index}: lanes {lane_cursor}..{end_lane} "
                            f"exceed complex total_lanes ({comp.total_lanes})"
                        )
                    span = set(range(lane_cursor, end_lane + 1))
                    overlap = used_lanes.intersection(span)
                    if overlap:
                        raise IrValidationError(
                            f"Socket {sock.socket_id}, Complex {comp.complex_id}, "
                            f"Port {port.port_index}: lane overlap on lanes {sorted(overlap)}"
                        )
                    used_lanes.update(span)

                    pname = port.name or f"S{sock.socket_id}_C{comp.complex_id}_P{port.port_index}"
                    if len(sub_widths) > 1:
                        pname = f"{pname}_{sub_idx}"

                    subports_ir.append(
                        SubportIR(
                            socket_id=sock.socket_id,
                            die_id=comp.die_id,
                            complex_id=comp.complex_id,
                            port_index=port.port_index,
                            subport_index=sub_idx,
                            name=pname,
                            enabled=port.enabled,
                            bifurcation=port.bifurcation,
                            start_lane=lane_cursor,
                            lane_width=width,
                            max_link_speed=port.max_link_speed,
                            slot_power_limit_mw=port.slot_power_limit_watts * 1000,
                            physical_slot_number=port.physical_slot_number,
                            hotplug=port.hotplug,
                            cxl_supported=port.cxl_supported,
                            clocking=port.clocking,
                            power_sequence=port.power_sequence,
                            phy_tuning=port.phy_tuning,
                            slot_metadata=port.slot_metadata,
                            retimer_present=port.retimer.present,
                            retimer_type=port.retimer.type,
                            retimer_i2c_bus=port.retimer.i2c_bus,
                            retimer_i2c_address=port.retimer.i2c_address,
                            i2c_route=port.retimer.i2c_route,
                        )
                    )
                    lane_cursor += width

                cursor_lane = max(cursor_lane, lane_cursor)

            complexes_ir.append(
                IoComplexIR(
                    complex_id=comp.complex_id,
                    die_id=comp.die_id,
                    total_lanes=comp.total_lanes,
                    subports=subports_ir,
                )
            )

        seen_pins: set[int] = set()
        gpios_ir: list[GpioPinIR] = []
        for grp in sock.gpios:
            for pin in grp.pins:
                if pin.pin_number in seen_pins:
                    raise IrValidationError(
                        f"Socket {sock.socket_id}: Duplicate GPIO pin_number {pin.pin_number}"
                    )
                seen_pins.add(pin.pin_number)
                gpios_ir.append(
                    GpioPinIR(
                        socket_id=sock.socket_id,
                        pin_number=pin.pin_number,
                        name=pin.name,
                        group_name=grp.group_name,
                        direction=pin.direction,
                        active_level=pin.active_level,
                        interrupt=pin.interrupt,
                    )
                )

        seen_periphs: set[tuple[BoardPeripheralType, int]] = set()
        periphs_ir: list[BoardPeripheralIR] = []
        for bp in sock.board_peripherals:
            key = (bp.type, bp.instance_uid)
            if key in seen_periphs:
                raise IrValidationError(
                    f"Socket {sock.socket_id}: Duplicate peripheral ({bp.type.value}, uid={bp.instance_uid})"
                )
            seen_periphs.add(key)
            if bp.type == BoardPeripheralType.I2C_DEVICE and bp.bus_address == 0:
                raise IrValidationError(
                    f"Socket {sock.socket_id}: I2C device '{bp.label}' requires non-zero 7-bit bus_address"
                )
            if bp.mmio and bp.io_port:
                raise IrValidationError(
                    f"Socket {sock.socket_id}: Peripheral '{bp.label}' cannot be both mmio and io_port"
                )
            periphs_ir.append(
                BoardPeripheralIR(
                    socket_id=sock.socket_id,
                    peripheral_type=bp.type,
                    label=bp.label,
                    enabled=bp.enabled,
                    instance_uid=bp.instance_uid,
                    bus_index=bp.bus_index,
                    bus_address=bp.bus_address,
                    mmio=bp.mmio,
                    io_port=bp.io_port,
                    base_address=bp.base_address,
                    address_length=bp.address_length,
                    irq_gsi=bp.irq_gsi,
                    irq_active_low=bp.irq_active_low,
                    irq_edge=bp.irq_edge,
                    clock_freq_hz=bp.clock_freq_hz,
                    acpi_hid=bp.acpi_hid,
                    compatible=bp.compatible,
                )
            )

        sockets_ir.append(
            SocketIR(
                socket_id=sock.socket_id,
                memory_policy=sock.memory_policy,
                io_complexes=complexes_ir,
                gpios=gpios_ir,
                board_peripherals=periphs_ir,
            )
        )

    return PlatformIR(
        schema_version=policy.schema_version,
        platform_name=policy.platform.name,
        revision=policy.platform.revision,
        vendor=policy.platform.vendor,
        chassis=policy.platform.chassis,
        description=policy.platform.description,
        sockets=sockets_ir,
        vendor_extensions=policy.vendor_extensions,
    )
