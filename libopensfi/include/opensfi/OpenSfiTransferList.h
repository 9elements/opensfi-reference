/** @file
 *  Normative Firmware Handoff v2 Transfer List (0x4A0FB10B) & openSFI Tags.
 *
 *  Binary wire format conforms byte-for-byte to:
 *    - Arm Firmware Handoff Specification v1.0 / Protocol Version 2
 *      (EDK2 ArmPkg/Include/IndustryStandard/ArmTransferList.h)
 *    - openSFI FAS v0.5 Section 8.6 (0x1000-0x1FFF openSFI tags,
 *      0x2000-0x2FFF SoC-family tags)
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#ifndef OPENSFI_TRANSFER_LIST_H_
#define OPENSFI_TRANSFER_LIST_H_

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <opensfi/OpenSfiStatus.h>

/* Firmware Handoff v2 Constants */
#define XFERLIST_SIGNATURE              0x4A0FB10BU
#define XFERLIST_VERSION                2U
#define XFERLIST_DEFAULT_ALIGNMENT_POW2 3U /* 2^3 = 8 bytes */
#define XFERLIST_FL_HAS_CHECKSUM        (1U << 0)

/* Standard Firmware Handoff Tags (0x0000 - 0x0FFF) -- NEVER COLLIDE */
#define XFERLIST_TAG_EMPTY                0x0000U
#define XFERLIST_TAG_FDT                  0x0001U
#define XFERLIST_TAG_HOB                  0x0002U
#define XFERLIST_TAG_HOB_LIST             0x0003U
#define XFERLIST_TAG_ACPI_TABLE_AGGREGATE 0x0004U /* Ready ACPI table(s) */
#define XFERLIST_TAG_TPM_EVENT_LOG        0x0005U
#define XFERLIST_TAG_TPM_CRB_BASE         0x0006U

/* Normative openSFI FAS v0.5 Tags (0x1000 - 0x1FFF) */
#define XFERLIST_TAG_OPENSFI_MIN          0x1000U
#define XFERLIST_TAG_BOOT_MODE            0x1001U /* FAS v0.5 Sec 8.6.2 */
#define XFERLIST_TAG_LOG                  0x1002U /* FAS v0.5 Sec 8.6.3 */

/* Proposed v0.6 openSFI Tags (0x1003 - 0x1FFF) */
#define XFERLIST_TAG_RESOURCE_DESCRIPTOR  0x1003U /* Memory/CAR/MMIO fragment */
#define XFERLIST_TAG_SMBIOS_RECORD        0x1004U /* Ready DMTF SMBIOS record */
#define XFERLIST_TAG_CPU_TOPOLOGY         0x1005U /* ISA-neutral CPU fragment */
#define XFERLIST_TAG_INTERRUPT_CTRL       0x1006U /* GICv3 or x86 APIC/IOAPIC */
#define XFERLIST_TAG_PCIE_TOPOLOGY        0x1007U /* ECAM/MMIO + Root Ports   */
#define XFERLIST_TAG_NUMA_AFFINITY        0x1008U /* SRAT affinity fragment   */
#define XFERLIST_TAG_UPCI_PROVENANCE      0x1009U /* Active UPCI policy audit */
#define XFERLIST_TAG_STAGE_TELEMETRY      0x100AU /* Per-stage latency/status */
#define XFERLIST_TAG_BOARD_PERIPHERAL     0x100BU /* Tier 0 UART/I2C/GPIO/SPI */
#define XFERLIST_TAG_GPIO_MAP             0x100CU /* Board GPIO pin wiring    */
#define XFERLIST_TAG_OPENSFI_MAX          0x1FFFU

/* SoC-Family / Vendor Extension Tags (0x2000 - 0x2FFF) */
#define XFERLIST_TAG_VENDOR_MIN           0x2000U
#define XFERLIST_TAG_VENDOR_MAX           0x2FFFU

#pragma pack(push, 1)

/**
 * Firmware Handoff v2 Transfer List Header (24 bytes).
 */
typedef struct {
  uint32_t Signature;   /* Must be 0x4A0FB10B */
  uint8_t  Checksum;    /* 8-bit modulo-256 sum of [0..UsedSize) == 0 */
  uint8_t  Version;     /* Protocol version (2) */
  uint8_t  HeaderSize;  /* Size of this header in bytes (24) */
  uint8_t  Alignment;   /* Power-of-two max alignment (min 3 => 8 bytes) */
  uint32_t UsedSize;    /* Header + all entries in bytes */
  uint32_t TotalSize;   /* Total allocated capacity in bytes */
  uint32_t Flags;       /* XFERLIST_FL_* */
  uint32_t Reserved;    /* Must be 0 */
} XFERLIST_HEADER;

/**
 * Firmware Handoff v2 Transfer Entry Header (8 bytes).
 * TagID occupies bits [23:0]; HeaderSize occupies bits [31:24].
 */
typedef struct {
  uint16_t TagIDLow;    /* Lower 16 bits of 24-bit TagID */
  uint8_t  TagIDHigh;   /* Upper 8 bits of 24-bit TagID */
  uint8_t  HeaderSize;  /* Size of this entry header in bytes (8) */
  uint32_t DataSize;    /* Payload size in bytes */
} XFERLIST_ENTRY_HEADER;

/* Tag 0x1001: XFERLIST_BOOT_MODE (FAS v0.5 Sec 8.6.2) */
typedef struct {
  uint32_t BootMode;    /* UEFI PI EFI_BOOT_MODE */
} XFERLIST_BOOT_MODE_DATA;

/* Tag 0x1002: XFERLIST_LOG header (FAS v0.5 Sec 8.6.3) */
typedef struct {
  uint32_t Instance;    /* Sequential instance ID starting at 0 */
  /* Followed by null-terminated UTF-8 event_log string */
} XFERLIST_LOG_HEADER;

/* Tag 0x1003: XFERLIST_RESOURCE_DESCRIPTOR */
typedef enum {
  XferResourceSystemMemory       = 0,
  XferResourceReservedMemory     = 1,
  XferResourceAcpiReclaimable    = 2,
  XferResourceAcpiNvs            = 3,
  XferResourceMmio               = 4,
  XferResourceFirmwareDevice     = 5,
  XferResourceTemporaryRam       = 6,
  XferResourceCxlMemory          = 7
} XFERLIST_RESOURCE_TYPE;

typedef struct {
  uint32_t Type;
  uint32_t Attributes;
  uint64_t PhysicalStart;
  uint64_t ResourceLength;
} XFERLIST_RESOURCE_DESCRIPTOR;

/* Tag 0x1005: XFERLIST_CPU_TOPOLOGY (variable-length core array) */
#define XFERLIST_CPU_ARCH_X86_64 1U
#define XFERLIST_CPU_ARCH_ARM64  2U

typedef struct {
  uint64_t HardwareID;  /* MPIDR_EL1 on ARM64, APIC ID on x86_64 */
  uint32_t NumaNodeID;
  uint32_t Flags;       /* Bit 0: Enabled, Bit 1: BSP */
} XFERLIST_CPU_CORE_ENTRY;

typedef struct {
  uint32_t Arch;
  uint32_t NumCpus;
  uint32_t Sockets;
  uint32_t Clusters;
  uint32_t CoresPerCluster;
  uint32_t ThreadsPerCore;
  /* Followed by XFERLIST_CPU_CORE_ENTRY Cores[NumCpus] */
} XFERLIST_CPU_TOPOLOGY_HEADER;

/* Tag 0x1006: XFERLIST_INTERRUPT_CTRL */
#define XFERLIST_INTC_TYPE_GICV3     1U
#define XFERLIST_INTC_TYPE_X86_APIC  2U

typedef struct {
  uint32_t ControllerType;
  uint32_t VersionMajor;
  uint32_t VersionMinor;
  uint32_t Reserved;
  uint64_t BaseAddr0;   /* GICD on ARM64; Local APIC base on x86 */
  uint64_t BaseAddr1;   /* GICR on ARM64; IOAPIC base on x86 */
  uint64_t BaseAddr2;   /* GIC ITS on ARM64; 0 on x86 */
} XFERLIST_INTERRUPT_CTRL_DESC;

/* Tag 0x1007: XFERLIST_PCIE_TOPOLOGY (variable-length root port array) */
#define XFERLIST_PCIE_PORT_FLAG_ENABLED      (1U << 0)
#define XFERLIST_PCIE_PORT_FLAG_SLOT_IMPL    (1U << 1)
#define XFERLIST_PCIE_PORT_FLAG_CXL          (1U << 2)
#define XFERLIST_PCIE_PORT_FLAG_HOTPLUG      (1U << 3)
#define XFERLIST_PCIE_PORT_FLAG_POLICY_CAP   (1U << 4)

typedef struct {
  uint16_t PortIndex;
  uint8_t  SocketID;
  uint8_t  Segment;
  uint8_t  Bus;
  uint8_t  Device;
  uint8_t  Function;
  uint8_t  MaxSpeedGen;
  uint8_t  MaxLinkWidth;
  uint8_t  CurrentSpeedGen;
  uint8_t  CurrentLinkWidth;
  uint8_t  Flags;
  uint32_t SlotPowerLimitMw;
  uint16_t PhysicalSlotNumber;
  uint16_t Reserved;
  char     SlotDesignation[32];
} XFERLIST_PCIE_ROOT_PORT_DESC;

typedef struct {
  uint16_t Segment;
  uint8_t  StartBus;
  uint8_t  EndBus;
  uint32_t PortCount;
  uint64_t EcamBase;
  uint64_t EcamSize;
  uint64_t Mmio32Base;
  uint64_t Mmio32Size;
  uint64_t Mmio64Base;
  uint64_t Mmio64Size;
  /* Followed by XFERLIST_PCIE_ROOT_PORT_DESC Ports[PortCount] */
} XFERLIST_PCIE_TOPOLOGY_HEADER;

/* Tag 0x1008: XFERLIST_NUMA_AFFINITY */
#define XFERLIST_NUMA_DOMAIN_MEMORY  1U
#define XFERLIST_NUMA_DOMAIN_CPU     2U
#define XFERLIST_NUMA_DOMAIN_CXL     3U

typedef struct {
  uint32_t DomainType;
  uint32_t ProximityDomain;
  uint64_t BaseAddress;
  uint64_t Length;
  uint32_t Flags;
  uint32_t Reserved;
} XFERLIST_NUMA_AFFINITY_DESC;

/* Tag 0x1009: XFERLIST_UPCI_PROVENANCE */
#define XFERLIST_UPCI_SOURCE_NONE              0U
#define XFERLIST_UPCI_SOURCE_STATIC_FALLBACK   1U
#define XFERLIST_UPCI_SOURCE_DYNAMIC_WIRE      2U
#define XFERLIST_UPCI_SOURCE_DEGRADED_FALLBACK 3U
#define XFERLIST_UPCI_FLAG_NV_ROLLBACK_ACTIVE  (1U << 8)
#define XFERLIST_UPCI_FLAG_UNSIGNED_REJECT     (1U << 9)
#define XFERLIST_UPCI_FLAG_REVOKED_KEY_REJECT  (1U << 10)
#define XFERLIST_UPCI_FLAG_UNKNOWN_KEY_REJECT  (1U << 11)
#define XFERLIST_UPCI_FLAG_BAD_SIG_REJECT      (1U << 12)
#define XFERLIST_UPCI_FLAG_TIER1_HYBRID        (1U << 13)
#define XFERLIST_UPCI_FLAG_ROLLBACK_REJECT     (1U << 14)
#define XFERLIST_UPCI_FLAG_AUTHENTICATED       (1U << 15)
/* Bits [23:16] encode the verified KeyID (0..255) when AUTHENTICATED is set. */
#define XFERLIST_UPCI_KEY_ID_SHIFT             16U
#define XFERLIST_UPCI_KEY_ID_MASK              0x00FF0000U
/* Bits [31:24] encode the active rollback floor (0..255) enforced at verify. */
#define XFERLIST_UPCI_RB_FLOOR_SHIFT           24U
#define XFERLIST_UPCI_RB_FLOOR_MASK            0xFF000000U

typedef struct {
  uint32_t PolicySource;
  uint32_t SchemaVersion;
  uint32_t WireCrc32;
  uint32_t WireLength;
  uint32_t TagCount;
  uint32_t Flags;
  char     BoardName[32];
} XFERLIST_UPCI_PROVENANCE_DESC;

/* Tag 0x100A: XFERLIST_STAGE_TELEMETRY */
typedef struct {
  uint32_t  StageID;
  uint32_t  Iteration;
  SFIStatus Status;
  uint64_t  DurationUs;
  uint32_t  OutputFlags;
  uint32_t  TransferListUsedBytes;
} XFERLIST_STAGE_TELEMETRY_DESC;

/* Tag 0x100B: XFERLIST_BOARD_PERIPHERAL (96 bytes, mirrors UPCI 0x000A) */
typedef struct {
  uint8_t  SocketID;
  uint8_t  PeripheralType; /* UPCI_PERIPH_TYPE_* */
  uint8_t  BusIndex;
  uint8_t  BusAddress;
  uint16_t Flags;          /* UPCI_PERIPH_FLAG_* */
  uint16_t InstanceUid;
  uint64_t BaseAddress;
  uint32_t AddressLength;
  uint32_t IrqGsi;
  uint32_t ClockFreqHz;
  char     AcpiHid[12];
  char     Compatible[32];
  char     Label[24];
} XFERLIST_BOARD_PERIPHERAL_DESC;

/* Tag 0x100C: XFERLIST_GPIO_MAP (32 bytes, mirrors UPCI 0x0004) */
typedef struct {
  uint8_t  SocketID;
  uint8_t  Direction;      /* 0=in, 1=out */
  uint8_t  ActiveLevel;    /* 0=low, 1=high */
  uint8_t  InterruptMode;
  uint16_t PinNumber;
  uint16_t Reserved;
  char     NetName[24];
} XFERLIST_GPIO_PIN_DESC;

#pragma pack(pop)

/* Compile-time wire layout assertions */
typedef char SfiAssertTlHdrSize[(sizeof(XFERLIST_HEADER) == 24) ? 1 : -1];
typedef char SfiAssertTeHdrSize[(sizeof(XFERLIST_ENTRY_HEADER) == 8) ? 1 : -1];
typedef char SfiAssertTlPeriphSize[(sizeof(XFERLIST_BOARD_PERIPHERAL_DESC) == 96) ? 1 : -1];
typedef char SfiAssertTlGpioSize[(sizeof(XFERLIST_GPIO_PIN_DESC) == 32) ? 1 : -1];

typedef struct {
  const XFERLIST_HEADER       *Header;
  uint32_t                    Offset;
} XFERLIST_ITERATOR;

#ifdef __cplusplus
extern "C" {
#endif

static inline uint32_t
XferListEntryGetTagID (
  const XFERLIST_ENTRY_HEADER *Entry
  )
{
  return (uint32_t)Entry->TagIDLow | ((uint32_t)Entry->TagIDHigh << 16);
}

static inline void
XferListEntrySetTagID (
  XFERLIST_ENTRY_HEADER *Entry,
  uint32_t              TagID
  )
{
  Entry->TagIDLow  = (uint16_t)(TagID & 0xFFFFU);
  Entry->TagIDHigh = (uint8_t)((TagID >> 16) & 0xFFU);
}

SFIStatus
XferListInit (
  XFERLIST_HEADER *Header,
  uint32_t        TotalSize
  );

SFIStatus
XferListValidate (
  const XFERLIST_HEADER *Header,
  uint32_t              MaxBufferSize
  );

void
XferListUpdateChecksum (
  XFERLIST_HEADER *Header
  );

SFIStatus
XferListAppend (
  XFERLIST_HEADER *Header,
  uint32_t        TagID,
  const void      *Payload,
  uint32_t        PayloadSize
  );

SFIStatus
XferListAppendSplit (
  XFERLIST_HEADER *Header,
  uint32_t        TagID,
  const void      *Prefix,
  uint32_t        PrefixSize,
  const void      *Suffix,
  uint32_t        SuffixSize
  );

SFIStatus
XferListReserveEntry (
  XFERLIST_HEADER *Header,
  uint32_t        TagID,
  uint32_t        PayloadSize,
  void            **PayloadOut
  );

SFIStatus
XferListAddResource (
  XFERLIST_HEADER        *Header,
  XFERLIST_RESOURCE_TYPE Type,
  uint64_t               PhysicalStart,
  uint64_t               ResourceLength,
  uint32_t               Attributes
  );

SFIStatus
XferListAddBootMode (
  XFERLIST_HEADER *Header,
  uint32_t        BootMode
  );

SFIStatus
XferListAddLog (
  XFERLIST_HEADER *Header,
  uint32_t        Instance,
  const char      *Message
  );

SFIStatus
XferListIterInit (
  const XFERLIST_HEADER *Header,
  XFERLIST_ITERATOR     *Iter
  );

bool
XferListIterNext (
  XFERLIST_ITERATOR           *Iter,
  uint32_t                    *TagIDOut,
  const void                  **PayloadOut,
  uint32_t                    *PayloadSizeOut
  );

SFIStatus
XferListFindFirst (
  const XFERLIST_HEADER *Header,
  uint32_t              TagID,
  const void            **PayloadOut,
  uint32_t              *PayloadSizeOut
  );

#ifdef __cplusplus
}
#endif

#endif /* OPENSFI_TRANSFER_LIST_H_ */
