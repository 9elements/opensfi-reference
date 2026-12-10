# Copyright 2026 Google LLC
# SPDX-License-Identifier: BSD-2-Clause-Patent

"""Vendor-neutral UPCI v0.2 enumerations and physical data models."""

from enum import Enum
from typing import Any
from pydantic import BaseModel, Field


class BifurcationMode(str, Enum):
    AUTO = "auto"
    X16 = "x16"
    X8X8 = "x8x8"
    X4X4X4X4 = "x4x4x4x4"
    X8X4X4 = "x8x4x4"
    X4X4X8 = "x4x4x8"
    X8 = "x8"
    X4 = "x4"
    X2 = "x2"
    X1 = "x1"

    @property
    def subport_widths(self) -> list[int]:
        widths = {
            BifurcationMode.AUTO: [16],
            BifurcationMode.X16: [16],
            BifurcationMode.X8X8: [8, 8],
            BifurcationMode.X4X4X4X4: [4, 4, 4, 4],
            BifurcationMode.X8X4X4: [8, 4, 4],
            BifurcationMode.X4X4X8: [4, 4, 8],
            BifurcationMode.X8: [8],
            BifurcationMode.X4: [4],
            BifurcationMode.X2: [2],
            BifurcationMode.X1: [1],
        }
        return widths[self]

    @property
    def lane_count(self) -> int:
        return sum(self.subport_widths)

    @property
    def wire_code(self) -> int:
        codes = {
            BifurcationMode.AUTO: 0,
            BifurcationMode.X16: 1,
            BifurcationMode.X8X8: 2,
            BifurcationMode.X4X4X4X4: 3,
            BifurcationMode.X8X4X4: 4,
            BifurcationMode.X4X4X8: 5,
            BifurcationMode.X8: 6,
            BifurcationMode.X4: 7,
            BifurcationMode.X2: 8,
            BifurcationMode.X1: 9,
        }
        return codes[self]


class PcieGen(int, Enum):
    GEN1 = 1
    GEN2 = 2
    GEN3 = 3
    GEN4 = 4
    GEN5 = 5
    GEN6 = 6


class HotplugType(str, Enum):
    DISABLED = "disabled"
    BASIC = "basic"
    MANAGED = "managed"


class RetimerType(str, Enum):
    NONE = "none"
    AST1060 = "ast1060"
    ARIES = "aries"
    PT5161L = "pt5161l"
    GENERIC_I2C = "generic_i2c"

    @property
    def wire_code(self) -> int:
        return {
            RetimerType.NONE: 0,
            RetimerType.AST1060: 1,
            RetimerType.ARIES: 2,
            RetimerType.PT5161L: 3,
            RetimerType.GENERIC_I2C: 4,
        }[self]


class ClockDomain(str, Enum):
    COMMON = "common"
    SRIS = "sris"
    SRNS = "srns"

    @property
    def wire_code(self) -> int:
        return {ClockDomain.COMMON: 0, ClockDomain.SRIS: 1, ClockDomain.SRNS: 2}[self]


class ChannelLossProfile(str, Enum):
    SHORT = "short"
    MEDIUM = "medium"
    LONG = "long"

    @property
    def wire_code(self) -> int:
        return {
            ChannelLossProfile.SHORT: 0,
            ChannelLossProfile.MEDIUM: 1,
            ChannelLossProfile.LONG: 2,
        }[self]


class SlotFormFactor(str, Enum):
    CEM_X16 = "cem_x16"
    CEM_X8 = "cem_x8"
    OCP_NIC_3_0 = "ocp_nic_3_0"
    E1_S = "e1_s"
    E3_S = "e3_s"
    M_2 = "m_2"

    @property
    def wire_code(self) -> int:
        return {
            SlotFormFactor.CEM_X16: 0,
            SlotFormFactor.CEM_X8: 1,
            SlotFormFactor.OCP_NIC_3_0: 2,
            SlotFormFactor.E1_S: 3,
            SlotFormFactor.E3_S: 4,
            SlotFormFactor.M_2: 5,
        }[self]


class ChassisLocation(str, Enum):
    FRONT = "front"
    REAR = "rear"
    INTERNAL = "internal"

    @property
    def wire_code(self) -> int:
        return {
            ChassisLocation.FRONT: 0,
            ChassisLocation.REAR: 1,
            ChassisLocation.INTERNAL: 2,
        }[self]


class GpioDirection(str, Enum):
    IN = "in"
    OUT = "out"


class GpioLevel(int, Enum):
    LOW = 0
    HIGH = 1


class InterruptTrigger(str, Enum):
    NONE = "none"
    EDGE_RISING = "edge_rising"
    EDGE_FALLING = "edge_falling"
    LEVEL_LOW = "level_low"
    LEVEL_HIGH = "level_high"

    @property
    def wire_code(self) -> int:
        return {
            InterruptTrigger.NONE: 0,
            InterruptTrigger.EDGE_RISING: 1,
            InterruptTrigger.EDGE_FALLING: 2,
            InterruptTrigger.LEVEL_LOW: 3,
            InterruptTrigger.LEVEL_HIGH: 4,
        }[self]


class I2cMuxHop(BaseModel):
    mux_address: int = Field(ge=0, le=0x7F)
    channel: int = Field(ge=0, le=7)


class I2cRoute(BaseModel):
    host_bus: int = Field(default=0, ge=0, le=255)
    hops: list[I2cMuxHop] = Field(default_factory=list, max_length=4)
    target_address: int = Field(ge=0, le=0x7F)


class RetimerConfig(BaseModel):
    present: bool = False
    type: RetimerType = RetimerType.NONE
    i2c_bus: int = Field(default=0, ge=0, le=255)
    i2c_address: int = Field(default=0, ge=0, le=0x7F)
    i2c_route: I2cRoute | None = None


class ClockingConfig(BaseModel):
    domain: ClockDomain = ClockDomain.COMMON
    refclk_source_id: int = Field(default=0, ge=0, le=255)


class PowerSequenceTiming(BaseModel):
    power_on_to_perst_delay_ms: int = Field(default=100, ge=0)
    perst_deassert_settle_delay_ms: int = Field(default=100, ge=0)


class PhyTuningConfig(BaseModel):
    loss_profile: ChannelLossProfile = ChannelLossProfile.MEDIUM
    tx_preset_root_port: int = Field(default=7, ge=0, le=9)
    tx_preset_endpoint: int = Field(default=4, ge=0, le=9)


class SlotMetadata(BaseModel):
    designation: str = ""
    form_factor: SlotFormFactor = SlotFormFactor.CEM_X16
    physical_location: ChassisLocation = ChassisLocation.REAR


class PciePortConfig(BaseModel):
    port_index: int = Field(ge=0, le=15)
    name: str = ""
    enabled: bool = True
    bifurcation: BifurcationMode = BifurcationMode.X16
    start_lane: int | None = Field(default=None, ge=0, le=15)
    max_link_speed: PcieGen = PcieGen.GEN5
    slot_power_limit_watts: int = Field(default=75, ge=0, le=600)
    physical_slot_number: int = Field(default=0, ge=0, le=8191)
    hotplug: HotplugType = HotplugType.DISABLED
    cxl_supported: bool = False
    retimer: RetimerConfig = Field(default_factory=RetimerConfig)
    clocking: ClockingConfig = Field(default_factory=ClockingConfig)
    power_sequence: PowerSequenceTiming = Field(default_factory=PowerSequenceTiming)
    phy_tuning: PhyTuningConfig = Field(default_factory=PhyTuningConfig)
    slot_metadata: SlotMetadata = Field(default_factory=SlotMetadata)


class IoComplexConfig(BaseModel):
    """Vendor-neutral physical PCIe/CXL I/O complex (not tied to IIO/NBIO/Cluster names)."""
    complex_id: int = Field(ge=0, le=15)
    die_id: int = Field(default=0, ge=0, le=7)
    total_lanes: int = Field(default=16, ge=1, le=32)
    ports: list[PciePortConfig] = Field(default_factory=list)


class MemoryPolicyConfig(BaseModel):
    channel_mask: int = Field(default=0xFF, ge=0, le=0xFF)
    max_speed_mtps: int = Field(default=4800, ge=0, le=12800)
    max_mem_limit_mb: int = Field(default=0, ge=0)
    ecc_required: bool = True
    interleave_enabled: bool = True


class GpioPinConfig(BaseModel):
    pin_number: int = Field(ge=0, le=1024)
    name: str
    direction: GpioDirection = GpioDirection.IN
    active_level: GpioLevel = GpioLevel.LOW
    interrupt: InterruptTrigger = InterruptTrigger.NONE
    description: str = ""


class GpioGroupConfig(BaseModel):
    group_name: str
    pins: list[GpioPinConfig] = Field(default_factory=list)


class BoardPeripheralType(str, Enum):
    UART = "uart"
    I2C_CONTROLLER = "i2c_controller"
    I2C_DEVICE = "i2c_device"
    GPIO_CONTROLLER = "gpio_controller"
    SPI_CONTROLLER = "spi_controller"

    @property
    def wire_code(self) -> int:
        return {
            BoardPeripheralType.UART: 1,
            BoardPeripheralType.I2C_CONTROLLER: 2,
            BoardPeripheralType.I2C_DEVICE: 3,
            BoardPeripheralType.GPIO_CONTROLLER: 4,
            BoardPeripheralType.SPI_CONTROLLER: 5,
        }[self]


class BoardPeripheralConfig(BaseModel):
    """Tier 0 portable board peripheral descriptor (UART/I2C/GPIO/SPI)."""
    type: BoardPeripheralType
    label: str = Field(min_length=1, max_length=23)
    enabled: bool = True
    instance_uid: int = Field(default=0, ge=0, le=65535)
    bus_index: int = Field(default=0, ge=0, le=255)
    bus_address: int = Field(default=0, ge=0, le=0x7F)
    mmio: bool = False
    io_port: bool = False
    base_address: int = Field(default=0, ge=0)
    address_length: int = Field(default=0, ge=0, le=0xFFFFFFFF)
    irq_gsi: int = Field(default=0, ge=0, le=0xFFFFFFFF)
    irq_active_low: bool = False
    irq_edge: bool = False
    clock_freq_hz: int = Field(default=0, ge=0, le=0xFFFFFFFF)
    acpi_hid: str = Field(default="PRP0001", max_length=11)
    compatible: str = Field(default="", max_length=31)


class SocketConfig(BaseModel):
    socket_id: int = Field(ge=0, le=7)
    memory_policy: MemoryPolicyConfig | None = None
    io_complexes: list[IoComplexConfig] = Field(default_factory=list)
    gpios: list[GpioGroupConfig] = Field(default_factory=list)
    board_peripherals: list[BoardPeripheralConfig] = Field(default_factory=list)


class BoardMetadata(BaseModel):
    name: str
    revision: int = Field(default=1, ge=0)
    vendor: str = Field(default="OCP")
    chassis: str = Field(default="1U")
    description: str = ""


class UpciPlatformPolicy(BaseModel):
    """Root UPCI v0.2 vendor-neutral board topology & policy document."""
    schema_version: str = Field(default="upci.v2")
    platform: BoardMetadata
    sockets: list[SocketConfig] = Field(min_length=1)
    vendor_extensions: dict[str, dict[str, Any]] = Field(default_factory=dict)
