/** @file
 *  Freestanding Ready-to-Install SMBIOS Record & ACPI Table Builders.
 *
 *  Produces standards-compliant DMTF SMBIOS Type 17 records (tag 0x1004)
 *  and ACPI MCFG tables (tag 0x0004) directly inside a Firmware Handoff v2
 *  Transfer List with zero host-firmware protocol dependencies.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#ifndef OPENSFI_SMBIOS_ACPI_H_
#define OPENSFI_SMBIOS_ACPI_H_

#include <stdint.h>
#include <opensfi/OpenSfiStatus.h>
#include <opensfi/OpenSfiTransferList.h>

#pragma pack(push, 1)

/* DMTF SMBIOS 3.x Record Header */
typedef struct {
  uint8_t  Type;
  uint8_t  Length;
  uint16_t Handle;
} OPENSFI_SMBIOS_HEADER;

/* DMTF SMBIOS Type 17 (Memory Device, Rev 3.2 formatted length = 0x54 / 84B) */
typedef struct {
  OPENSFI_SMBIOS_HEADER Header;
  uint16_t PhysicalMemoryArrayHandle;
  uint16_t MemoryErrorInfoHandle;
  uint16_t TotalWidth;
  uint16_t DataWidth;
  uint16_t Size;
  uint8_t  FormFactor;
  uint8_t  DeviceSet;
  uint8_t  DeviceLocator;
  uint8_t  BankLocator;
  uint8_t  MemoryType;
  uint16_t TypeDetail;
  uint16_t Speed;
  uint8_t  Manufacturer;
  uint8_t  SerialNumber;
  uint8_t  AssetTag;
  uint8_t  PartNumber;
  uint8_t  Attributes;
  uint32_t ExtendedSize;
  uint16_t ConfiguredMemorySpeed;
  uint16_t MinimumVoltage;
  uint16_t MaximumVoltage;
  uint16_t ConfiguredVoltage;
} OPENSFI_SMBIOS_TYPE17_BODY;

/* DMTF SMBIOS Type 9 (System Slots, Rev 2.6 formatted length = 0x11 / 17B) */
typedef struct {
  OPENSFI_SMBIOS_HEADER Header;
  uint8_t  SlotDesignation;
  uint8_t  SlotType;
  uint8_t  SlotDataBusWidth;
  uint8_t  CurrentUsage;
  uint8_t  SlotLength;
  uint16_t SlotID;
  uint8_t  SlotCharacteristics1;
  uint8_t  SlotCharacteristics2;
  uint16_t SegmentGroupNum;
  uint8_t  BusNum;
  uint8_t  DevFuncNum;
} OPENSFI_SMBIOS_TYPE9_BODY;

/* Standard ACPI Table Header (36 bytes) */
typedef struct {
  uint32_t Signature;
  uint32_t Length;
  uint8_t  Revision;
  uint8_t  Checksum;
  uint8_t  OemId[6];
  uint8_t  OemTableId[8];
  uint32_t OemRevision;
  uint32_t CreatorId;
  uint32_t CreatorRevision;
} OPENSFI_ACPI_HEADER;

/* PCI Firmware Spec ACPI MCFG Allocation Entry (16 bytes) */
typedef struct {
  uint64_t BaseAddress;
  uint16_t PciSegmentGroup;
  uint8_t  StartBusNumber;
  uint8_t  EndBusNumber;
  uint32_t Reserved;
} OPENSFI_ACPI_MCFG_ALLOC;

/* Complete ACPI MCFG Table (Single Segment, 60 bytes) */
typedef struct {
  OPENSFI_ACPI_HEADER     Header;
  uint64_t                Reserved;
  OPENSFI_ACPI_MCFG_ALLOC Allocation;
} OPENSFI_ACPI_MCFG_TABLE;

/* CXL 3.0 Spec CEDT Host Bridge Structure (CHBS, Type 0, 32 bytes) */
typedef struct {
  uint8_t  Type;            /* 0 = CHBS */
  uint8_t  Reserved;
  uint16_t RecordLength;    /* 32 */
  uint32_t Uid;             /* Matches ACPI Host Bridge _UID */
  uint32_t CxlVersion;      /* 0 = CXL 1.1, 1 = CXL 2.0/3.0 */
  uint32_t Reserved2;
  uint64_t Base;            /* CHBCR / RCRB base address */
  uint64_t Length;          /* Register block length (0x10000 for CXL 2.0+) */
} OPENSFI_ACPI_CEDT_CHBS;

/* Complete ACPI CEDT Table (Single CHBS, 68 bytes) */
typedef struct {
  OPENSFI_ACPI_HEADER    Header;
  OPENSFI_ACPI_CEDT_CHBS Chbs;
} OPENSFI_ACPI_CEDT_TABLE;

/* ACPI 6.4 SRAT Header (48 bytes) & Subtable Structures */
typedef struct {
  OPENSFI_ACPI_HEADER Header;
  uint32_t            Reserved1; /* Must be 1 per ACPI spec */
  uint64_t            Reserved2;
} OPENSFI_ACPI_SRAT_HEADER;

typedef struct {
  uint8_t  Type;               /* 0 = Local APIC Affinity */
  uint8_t  Length;             /* 16 */
  uint8_t  ProximityDomainLow;
  uint8_t  ApicId;
  uint32_t Flags;              /* Bit 0 = Enabled */
  uint8_t  LocalSapicEid;
  uint8_t  ProximityDomainHigh[3];
  uint32_t ClockDomain;
} OPENSFI_ACPI_SRAT_LAPIC;

typedef struct {
  uint8_t  Type;               /* 1 = Memory Affinity */
  uint8_t  Length;             /* 40 */
  uint32_t ProximityDomain;
  uint16_t Reserved1;
  uint32_t BaseAddressLow;
  uint32_t BaseAddressHigh;
  uint32_t LengthLow;
  uint32_t LengthHigh;
  uint32_t Reserved2;
  uint32_t Flags;              /* Bit 0 = Enabled, Bit 1 = Hot Pluggable */
  uint64_t Reserved3;
} OPENSFI_ACPI_SRAT_MEM;

typedef struct {
  uint8_t  Type;               /* 2 = x2APIC Affinity */
  uint8_t  Length;             /* 24 */
  uint16_t Reserved1;
  uint32_t ProximityDomain;
  uint32_t X2ApicId;
  uint32_t Flags;              /* Bit 0 = Enabled */
  uint32_t ClockDomain;
  uint32_t Reserved2;
} OPENSFI_ACPI_SRAT_X2APIC;

typedef struct {
  uint8_t  Type;               /* 3 = GICC Affinity */
  uint8_t  Length;             /* 18 */
  uint32_t ProximityDomain;
  uint32_t AcpiProcessorUid;
  uint32_t Flags;              /* Bit 0 = Enabled */
  uint32_t ClockDomain;
} OPENSFI_ACPI_SRAT_GICC;

#pragma pack(pop)

/* Dynamic AML SSDT Generation Modes */
#define OPENSFI_ACPI_SSDT_DEFINE_DEVICES  0U /* Emit Device(RPxx) under Scope(\_SB.<Root>) */
#define OPENSFI_ACPI_SSDT_EXTEND_EXISTING 1U /* Attach _DSD onto existing Scope(\_SB.<Br>.<Dev>) */

typedef struct {
  XFERLIST_PCIE_ROOT_PORT_DESC Port;
  char                         ScopePath[32]; /* Optional e.g. "\\_SB.PC01.RP31" (Mode 1) */
} OPENSFI_ACPI_SLOT_ENTRY;

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Appends a complete, ready-to-install DMTF SMBIOS Type 17 record (with
 * double-NUL terminated string table) under XFERLIST_TAG_SMBIOS_RECORD.
 */
SFIStatus
OpenSfiAppendSmbiosType17 (
  XFERLIST_HEADER *Header,
  uint16_t        Handle,
  uint64_t        SizeBytes,
  uint16_t        SpeedMtps,
  const char      *DeviceLocator,
  const char      *BankLocator,
  const char      *Manufacturer,
  const char      *PartNumber
  );

/**
 * Synthesizes a DMTF SMBIOS Type 9 (System Slots) record in caller-provided
 * storage from a semantic XFERLIST_PCIE_ROOT_PORT_DESC fragment (0x1007).
 * Intended for Host FW (EDK2/coreboot/U-Boot) fragment-to-table synthesis.
 */
SFIStatus
OpenSfiBuildSmbiosType9FromPort (
  const XFERLIST_PCIE_ROOT_PORT_DESC *Port,
  uint16_t                           Handle,
  uint8_t                            *OutBuf,
  uint32_t                           OutCap,
  uint32_t                           *OutLen
  );

/**
 * Appends a complete, checksummed ACPI MCFG table under
 * XFERLIST_TAG_ACPI_TABLE_AGGREGATE (0x0004).
 */
SFIStatus
OpenSfiAppendAcpiMcfg (
  XFERLIST_HEADER *Header,
  uint64_t        EcamBase,
  uint16_t        Segment,
  uint8_t         StartBus,
  uint8_t         EndBus
  );

/**
 * Appends a complete, checksummed CXL Early Discovery Table (CEDT) under
 * XFERLIST_TAG_ACPI_TABLE_AGGREGATE (0x0004).
 */
SFIStatus
OpenSfiAppendAcpiCedt (
  XFERLIST_HEADER *Header,
  uint32_t        HostBridgeUid,
  uint32_t        CxlVersion,
  uint64_t        ChbsBase,
  uint64_t        ChbsLength
  );

/**
 * Synthesizes a complete, checksummed ACPI 6.4 SRAT table directly from
 * Transfer List v2 entries (0x1005 CPU_TOPOLOGY + 0x1008 NUMA_AFFINITY).
 * Uses x2APIC/LAPIC affinity on x86_64 and GICC affinity on ARM64, and marks
 * XFERLIST_NUMA_DOMAIN_CXL memory windows hot-pluggable.
 */
SFIStatus
OpenSfiBuildAcpiSratFromTl (
  const XFERLIST_HEADER *Header,
  uint8_t               *OutBuf,
  uint32_t              OutCap,
  uint32_t              *OutLen
  );

/**
 * Dynamically emits a spec-compliant, checksummed ACPI 6.4 AML SSDT table
 * describing openSFI PCIe Root Ports and UPCI policy provenance.
 *
 *   - Mode OPENSFI_ACPI_SSDT_DEFINE_DEVICES: creates Device(RPxx) with _ADR,
 *     _SUN, _STA, and _DSD inside Scope(DefaultRootScope, e.g. "\\_SB.PCI0").
 *   - Mode OPENSFI_ACPI_SSDT_EXTEND_EXISTING: opens Scope(Entry.ScopePath) for
 *     each port whose DSDT device already exists and attaches _DSD properties.
 *
 * When Prov != NULL, also emits Device(\_SB.OSFI) (_HID="PRP0001") carrying
 * verified UPCI provenance properties in _DSD.
 */
SFIStatus
OpenSfiBuildAcpiPcieSlotsSsdt (
  const char                          *DefaultRootScope,
  const OPENSFI_ACPI_SLOT_ENTRY       *Entries,
  uint32_t                            EntryCount,
  const XFERLIST_UPCI_PROVENANCE_DESC *Prov,
  uint32_t                            Mode,
  uint8_t                             *OutBuf,
  uint32_t                            OutCap,
  uint32_t                            *OutLen
  );

/**
 * Dynamically emits a spec-compliant, checksummed ACPI 6.4 AML SSDT table
 * ('SFIPERIP') describing Tier 0 board peripherals (0x100B UART/I2C/GPIO/SPI
 * with _HID, _UID, _STA, optional _CRS Memory32Fixed+Interrupt, and _DSD),
 * board GPIO maps (0x100C), and Tier 1 opaque vendor extension provenance
 * (0x2000-0x2FFF).
 *
 * Returns SFI_STATUS_NOT_FOUND if no peripherals, GPIOs, or vendor extensions
 * are present in the Transfer List.
 */
SFIStatus
OpenSfiBuildAcpiBoardPeripheralsSsdt (
  const XFERLIST_HEADER *Header,
  uint8_t               *OutBuf,
  uint32_t              OutCap,
  uint32_t              *OutLen
  );

#ifdef __cplusplus
}
#endif

#endif /* OPENSFI_SMBIOS_ACPI_H_ */
