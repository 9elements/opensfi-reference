/** @file
 *  Freestanding Ready-to-Install SMBIOS Type 17 & ACPI MCFG Builders.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include <opensfi/OpenSfiSmbiosAcpi.h>
#include <opensfi/OpenSfiUpciWire.h>
#include "SfiMem.h"

static uint8_t
AppendSmbiosString (
  uint8_t    *Buf,
  uint32_t   BufCap,
  uint32_t   *Offset,
  uint8_t    *NextIndex,
  const char *Str
  )
{
  uint32_t Len;
  uint8_t  AssignedIdx;

  if (Str == NULL || Str[0] == '\0') {
    return 0U;
  }

  Len = (uint32_t)SfiStrLen(Str) + 1U;
  if (Len > BufCap - *Offset) {
    return 0U;
  }

  SfiMemCopy(Buf + *Offset, Str, Len);
  *Offset += Len;
  AssignedIdx = *NextIndex;
  (*NextIndex)++;
  return AssignedIdx;
}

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
  )
{
  uint8_t                    RecordBuf[256];
  OPENSFI_SMBIOS_TYPE17_BODY Body;
  uint64_t                   SizeMb;
  uint32_t                   StrOffset;
  uint8_t                    StrIdx;

  if (Header == NULL) {
    return SFI_STATUS_INVALID_PARAMETER;
  }

  SfiMemZero(&Body, sizeof(Body));
  SfiMemZero(RecordBuf, sizeof(RecordBuf));

  Body.Header.Type              = 17U;
  Body.Header.Length            = (uint8_t)sizeof(OPENSFI_SMBIOS_TYPE17_BODY);
  Body.Header.Handle            = Handle;
  Body.PhysicalMemoryArrayHandle = 0x1000U;
  Body.MemoryErrorInfoHandle    = 0xFFFEU;
  Body.TotalWidth               = 72U;
  Body.DataWidth                = 64U;
  Body.FormFactor               = 0x09U; /* DIMM */
  Body.MemoryType               = 0x22U; /* DDR5 */
  Body.TypeDetail               = 0x0080U; /* Synchronous */
  Body.Speed                    = SpeedMtps;
  Body.ConfiguredMemorySpeed    = SpeedMtps;
  Body.Attributes               = 0x01U; /* Rank 1 */
  Body.MinimumVoltage           = 1100U;
  Body.MaximumVoltage           = 1100U;
  Body.ConfiguredVoltage        = 1100U;

  SizeMb = SizeBytes / (1024ULL * 1024ULL);
  if (SizeMb >= 0x7FFFULL) {
    Body.Size         = 0x7FFFU;
    Body.ExtendedSize = (uint32_t)(SizeMb & 0x7FFFFFFFULL);
  } else {
    Body.Size         = (uint16_t)SizeMb;
    Body.ExtendedSize = 0U;
  }

  StrOffset = (uint32_t)sizeof(OPENSFI_SMBIOS_TYPE17_BODY);
  StrIdx    = 1U;

  Body.DeviceLocator = AppendSmbiosString(
    RecordBuf,
    sizeof(RecordBuf) - 2U,
    &StrOffset,
    &StrIdx,
    DeviceLocator
    );
  Body.BankLocator = AppendSmbiosString(
    RecordBuf,
    sizeof(RecordBuf) - 2U,
    &StrOffset,
    &StrIdx,
    BankLocator
    );
  Body.Manufacturer = AppendSmbiosString(
    RecordBuf,
    sizeof(RecordBuf) - 2U,
    &StrOffset,
    &StrIdx,
    Manufacturer
    );
  Body.PartNumber = AppendSmbiosString(
    RecordBuf,
    sizeof(RecordBuf) - 2U,
    &StrOffset,
    &StrIdx,
    PartNumber
    );

  /* DMTF DSP0134: two NUL bytes terminate an empty string set; one trailing NUL
   * terminates a non-empty string set after the final string's NUL. */
  if (StrIdx == 1U) {
    RecordBuf[StrOffset++] = 0U;
    RecordBuf[StrOffset++] = 0U;
  } else {
    RecordBuf[StrOffset++] = 0U;
  }

  SfiMemCopy(RecordBuf, &Body, sizeof(Body));

  return XferListAppend(
    Header,
    XFERLIST_TAG_SMBIOS_RECORD,
    RecordBuf,
    StrOffset
    );
}

SFIStatus
OpenSfiAppendAcpiMcfg (
  XFERLIST_HEADER *Header,
  uint64_t        EcamBase,
  uint16_t        Segment,
  uint8_t         StartBus,
  uint8_t         EndBus
  )
{
  OPENSFI_ACPI_MCFG_TABLE Table;
  const uint8_t           *Bytes;
  uint8_t                 Sum;
  uint32_t                Idx;

  if (Header == NULL || EcamBase == 0ULL) {
    return SFI_STATUS_INVALID_PARAMETER;
  }

  SfiMemZero(&Table, sizeof(Table));
  /* 'MCFG' little-endian */
  Table.Header.Signature       = 0x4746434DU;
  Table.Header.Length          = (uint32_t)sizeof(Table);
  Table.Header.Revision        = 1U;
  SfiMemCopy(Table.Header.OemId, "OCPSFI", 6U);
  SfiMemCopy(Table.Header.OemTableId, "OPENSFI ", 8U);
  Table.Header.OemRevision     = 1U;
  Table.Header.CreatorId       = 0x4946534FU; /* 'OSFI' */
  Table.Header.CreatorRevision = 1U;

  Table.Allocation.BaseAddress     = EcamBase;
  Table.Allocation.PciSegmentGroup = Segment;
  Table.Allocation.StartBusNumber  = StartBus;
  Table.Allocation.EndBusNumber    = EndBus;

  Bytes = (const uint8_t *)&Table;
  Sum = 0U;
  for (Idx = 0; Idx < sizeof(Table); Idx++) {
    Sum = (uint8_t)(Sum + Bytes[Idx]);
  }
  Table.Header.Checksum = (uint8_t)(0x100U - (uint32_t)Sum);

  return XferListAppend(
    Header,
    XFERLIST_TAG_ACPI_TABLE_AGGREGATE,
    &Table,
    (uint32_t)sizeof(Table)
    );
}

static uint8_t
MapPcieSlotType (
  uint8_t MaxGen,
  uint8_t LaneWidth
  )
{
  /* DMTF DSP0134 Table 44: PCIe Gen3 (0xB1..0xB6), Gen4 (0xB8..0xBD), Gen5 (0xBE..0xC3) */
  if (MaxGen >= 5U) {
    if (LaneWidth >= 16U) {
      return 0xC3U;
    }
    if (LaneWidth >= 8U) {
      return 0xC2U;
    }
    if (LaneWidth >= 4U) {
      return 0xC1U;
    }
    return 0xBFU;
  }
  if (MaxGen == 4U) {
    if (LaneWidth >= 16U) {
      return 0xBDU;
    }
    if (LaneWidth >= 8U) {
      return 0xBCU;
    }
    if (LaneWidth >= 4U) {
      return 0xBBU;
    }
    return 0xB9U;
  }
  if (MaxGen == 3U) {
    if (LaneWidth >= 16U) {
      return 0xB6U;
    }
    if (LaneWidth >= 8U) {
      return 0xB5U;
    }
    if (LaneWidth >= 4U) {
      return 0xB4U;
    }
    return 0xB2U;
  }
  return 0xA5U; /* PCI Express */
}

static uint8_t
MapPcieBusWidth (
  uint8_t LaneWidth
  )
{
  if (LaneWidth >= 16U) {
    return 0x0CU; /* 16x */
  }
  if (LaneWidth >= 8U) {
    return 0x0BU; /* 8x */
  }
  if (LaneWidth >= 4U) {
    return 0x0AU; /* 4x */
  }
  if (LaneWidth >= 2U) {
    return 0x09U; /* 2x */
  }
  return 0x08U;   /* 1x */
}

SFIStatus
OpenSfiBuildSmbiosType9FromPort (
  const XFERLIST_PCIE_ROOT_PORT_DESC *Port,
  uint16_t                           Handle,
  uint8_t                            *OutBuf,
  uint32_t                           OutCap,
  uint32_t                           *OutLen
  )
{
  OPENSFI_SMBIOS_TYPE9_BODY Body;
  uint32_t                  StrOffset;
  uint8_t                   StrIdx;
  const char                *Desig;

  if (Port == NULL || OutBuf == NULL || OutLen == NULL ||
      OutCap < (uint32_t)sizeof(OPENSFI_SMBIOS_TYPE9_BODY) + 2U) {
    return SFI_STATUS_INVALID_PARAMETER;
  }

  SfiMemZero(&Body, sizeof(Body));
  SfiMemZero(OutBuf, OutCap);

  Body.Header.Type     = 9U;
  Body.Header.Length   = (uint8_t)sizeof(OPENSFI_SMBIOS_TYPE9_BODY);
  Body.Header.Handle   = Handle;
  Body.SlotType        = MapPcieSlotType(Port->MaxSpeedGen, Port->MaxLinkWidth);
  Body.SlotDataBusWidth = MapPcieBusWidth(Port->MaxLinkWidth);
  Body.CurrentUsage    = ((Port->Flags & XFERLIST_PCIE_PORT_FLAG_ENABLED) != 0U)
                           ? 0x03U /* Available */
                           : 0x05U; /* Unavailable */
  Body.SlotLength      = (Port->MaxLinkWidth >= 8U) ? 0x04U : 0x03U; /* Long / Short */
  Body.SlotID          = Port->PhysicalSlotNumber;
  Body.SlotCharacteristics1 = 0x04U; /* 3.3V */
  Body.SlotCharacteristics2 = 0x01U; /* PME# */
  if ((Port->Flags & XFERLIST_PCIE_PORT_FLAG_ENABLED) != 0U &&
      (Port->Flags & XFERLIST_PCIE_PORT_FLAG_HOTPLUG) != 0U) {
    Body.SlotCharacteristics2 |= 0x02U; /* Hot-plug devices supported */
  }
  Body.SegmentGroupNum = (uint16_t)Port->Segment;
  Body.BusNum          = Port->Bus;
  Body.DevFuncNum      = (uint8_t)((Port->Device << 3) | (Port->Function & 0x07U));

  StrOffset = (uint32_t)sizeof(OPENSFI_SMBIOS_TYPE9_BODY);
  StrIdx    = 1U;
  Desig     = (Port->SlotDesignation[0] != '\0') ? Port->SlotDesignation : "PCIE_SLOT";

  Body.SlotDesignation = AppendSmbiosString(
    OutBuf,
    OutCap - 2U,
    &StrOffset,
    &StrIdx,
    Desig
    );
  if (StrIdx == 1U) {
    OutBuf[StrOffset++] = 0U;
    OutBuf[StrOffset++] = 0U;
  } else {
    OutBuf[StrOffset++] = 0U;
  }

  SfiMemCopy(OutBuf, &Body, sizeof(Body));
  *OutLen = StrOffset;
  return SFI_SUCCESS;
}

SFIStatus
OpenSfiAppendAcpiCedt (
  XFERLIST_HEADER *Header,
  uint32_t        HostBridgeUid,
  uint32_t        CxlVersion,
  uint64_t        ChbsBase,
  uint64_t        ChbsLength
  )
{
  OPENSFI_ACPI_CEDT_TABLE Table;
  const uint8_t           *Bytes;
  uint8_t                 Sum;
  uint32_t                Idx;

  if (Header == NULL || ChbsBase == 0ULL || ChbsLength == 0ULL) {
    return SFI_STATUS_INVALID_PARAMETER;
  }

  SfiMemZero(&Table, sizeof(Table));
  /* 'CEDT' little-endian */
  Table.Header.Signature       = 0x54444543U;
  Table.Header.Length          = (uint32_t)sizeof(Table);
  Table.Header.Revision        = 1U;
  SfiMemCopy(Table.Header.OemId, "OCPSFI", 6U);
  SfiMemCopy(Table.Header.OemTableId, "OPENSFI ", 8U);
  Table.Header.OemRevision     = 1U;
  Table.Header.CreatorId       = 0x4946534FU; /* 'OSFI' */
  Table.Header.CreatorRevision = 1U;

  Table.Chbs.Type         = 0U; /* CHBS */
  Table.Chbs.RecordLength = (uint16_t)sizeof(OPENSFI_ACPI_CEDT_CHBS);
  Table.Chbs.Uid          = HostBridgeUid;
  Table.Chbs.CxlVersion   = CxlVersion;
  Table.Chbs.Base         = ChbsBase;
  Table.Chbs.Length       = ChbsLength;

  Bytes = (const uint8_t *)&Table;
  Sum = 0U;
  for (Idx = 0U; Idx < sizeof(Table); Idx++) {
    Sum = (uint8_t)(Sum + Bytes[Idx]);
  }
  Table.Header.Checksum = (uint8_t)(0x100U - (uint32_t)Sum);

  return XferListAppend(
    Header,
    XFERLIST_TAG_ACPI_TABLE_AGGREGATE,
    &Table,
    (uint32_t)sizeof(Table)
    );
}

static void
AcpiFinalizeChecksum (
  uint8_t  *Table,
  uint32_t Length
  )
{
  uint8_t  Sum;
  uint32_t Idx;

  Table[9] = 0U;
  Sum      = 0U;
  for (Idx = 0U; Idx < Length; Idx++) {
    Sum = (uint8_t)(Sum + Table[Idx]);
  }
  Table[9] = (uint8_t)(0x100U - (uint32_t)Sum);
}

static void
AcpiInitHeader (
  OPENSFI_ACPI_HEADER *Hdr,
  uint32_t            Signature,
  uint8_t             Revision,
  const char          OemTableId[8]
  )
{
  SfiMemZero(Hdr, sizeof(*Hdr));
  Hdr->Signature       = Signature;
  Hdr->Revision        = Revision;
  SfiMemCopy(Hdr->OemId, "OCPSFI", 6U);
  SfiMemCopy(Hdr->OemTableId, OemTableId, 8U);
  Hdr->OemRevision     = 1U;
  Hdr->CreatorId       = 0x4946534FU; /* 'OSFI' */
  Hdr->CreatorRevision = 1U;
}

SFIStatus
OpenSfiBuildAcpiSratFromTl (
  const XFERLIST_HEADER *Header,
  uint8_t               *OutBuf,
  uint32_t              OutCap,
  uint32_t              *OutLen
  )
{
  OPENSFI_ACPI_SRAT_HEADER SratHdr;
  XFERLIST_ITERATOR        Iter;
  uint32_t                 TagId;
  const void               *Payload;
  uint32_t                 PayloadSize;
  uint32_t                 Off;
  uint32_t                 SubCount;

  if (Header == NULL || OutBuf == NULL || OutLen == NULL ||
      OutCap < (uint32_t)sizeof(OPENSFI_ACPI_SRAT_HEADER)) {
    return SFI_STATUS_INVALID_PARAMETER;
  }

  SfiMemZero(&SratHdr, sizeof(SratHdr));
  AcpiInitHeader(&SratHdr.Header, 0x54415253U, 3U, "SFISRAT "); /* 'SRAT' */
  SratHdr.Reserved1 = 1U;
  SfiMemCopy(OutBuf, &SratHdr, sizeof(SratHdr));
  Off      = (uint32_t)sizeof(SratHdr);
  SubCount = 0U;

  if (XferListIterInit(Header, &Iter) != SFI_SUCCESS) {
    return SFI_STATUS_INVALID_FORMAT;
  }

  while (XferListIterNext(&Iter, &TagId, &Payload, &PayloadSize)) {
    if (TagId == XFERLIST_TAG_CPU_TOPOLOGY &&
        PayloadSize >= (uint32_t)sizeof(XFERLIST_CPU_TOPOLOGY_HEADER)) {
      XFERLIST_CPU_TOPOLOGY_HEADER CpuHdr;
      const uint8_t                *CoreBytes;
      uint32_t                     Idx;

      SfiMemCopy(&CpuHdr, Payload, sizeof(CpuHdr));
      CoreBytes = (const uint8_t *)Payload + sizeof(CpuHdr);
      for (Idx = 0U;
           Idx < CpuHdr.NumCpus &&
           (uint32_t)sizeof(CpuHdr) + (Idx + 1U) * (uint32_t)sizeof(XFERLIST_CPU_CORE_ENTRY) <= PayloadSize;
           Idx++) {
        XFERLIST_CPU_CORE_ENTRY Core;

        SfiMemCopy(&Core, CoreBytes + Idx * sizeof(Core), sizeof(Core));
        if ((Core.Flags & 1U) == 0U) {
          continue;
        }
        if (CpuHdr.Arch == XFERLIST_CPU_ARCH_ARM64) {
          OPENSFI_ACPI_SRAT_GICC Gicc;

          if (Off + (uint32_t)sizeof(Gicc) > OutCap) {
            return SFI_STATUS_BUFFER_TOO_SMALL;
          }
          SfiMemZero(&Gicc, sizeof(Gicc));
          Gicc.Type             = 3U;
          Gicc.Length           = (uint8_t)sizeof(Gicc);
          Gicc.ProximityDomain  = Core.NumaNodeID;
          Gicc.AcpiProcessorUid = Idx;
          Gicc.Flags            = 1U;
          SfiMemCopy(OutBuf + Off, &Gicc, sizeof(Gicc));
          Off += (uint32_t)sizeof(Gicc);
          SubCount++;
        } else if (Core.HardwareID >= 255ULL || Core.NumaNodeID >= 256U) {
          OPENSFI_ACPI_SRAT_X2APIC X2;

          if (Off + (uint32_t)sizeof(X2) > OutCap) {
            return SFI_STATUS_BUFFER_TOO_SMALL;
          }
          SfiMemZero(&X2, sizeof(X2));
          X2.Type            = 2U;
          X2.Length          = (uint8_t)sizeof(X2);
          X2.ProximityDomain = Core.NumaNodeID;
          X2.X2ApicId        = (uint32_t)Core.HardwareID;
          X2.Flags           = 1U;
          SfiMemCopy(OutBuf + Off, &X2, sizeof(X2));
          Off += (uint32_t)sizeof(X2);
          SubCount++;
        } else {
          OPENSFI_ACPI_SRAT_LAPIC Lapic;

          if (Off + (uint32_t)sizeof(Lapic) > OutCap) {
            return SFI_STATUS_BUFFER_TOO_SMALL;
          }
          SfiMemZero(&Lapic, sizeof(Lapic));
          Lapic.Type               = 0U;
          Lapic.Length             = (uint8_t)sizeof(Lapic);
          Lapic.ProximityDomainLow = (uint8_t)(Core.NumaNodeID & 0xFFU);
          Lapic.ApicId             = (uint8_t)(Core.HardwareID & 0xFFU);
          Lapic.Flags              = 1U;
          SfiMemCopy(OutBuf + Off, &Lapic, sizeof(Lapic));
          Off += (uint32_t)sizeof(Lapic);
          SubCount++;
        }
      }
    } else if (TagId == XFERLIST_TAG_NUMA_AFFINITY &&
               PayloadSize >= (uint32_t)sizeof(XFERLIST_NUMA_AFFINITY_DESC)) {
      XFERLIST_NUMA_AFFINITY_DESC Numa;
      OPENSFI_ACPI_SRAT_MEM       Mem;

      SfiMemCopy(&Numa, Payload, sizeof(Numa));
      if (Numa.DomainType != XFERLIST_NUMA_DOMAIN_MEMORY &&
          Numa.DomainType != XFERLIST_NUMA_DOMAIN_CXL) {
        continue;
      }
      if (Numa.Length == 0ULL) {
        continue;
      }
      if (Off + (uint32_t)sizeof(Mem) > OutCap) {
        return SFI_STATUS_BUFFER_TOO_SMALL;
      }
      SfiMemZero(&Mem, sizeof(Mem));
      Mem.Type            = 1U;
      Mem.Length          = (uint8_t)sizeof(Mem);
      Mem.ProximityDomain = Numa.ProximityDomain;
      Mem.BaseAddressLow  = (uint32_t)(Numa.BaseAddress & 0xFFFFFFFFULL);
      Mem.BaseAddressHigh = (uint32_t)((Numa.BaseAddress >> 32) & 0xFFFFFFFFULL);
      Mem.LengthLow       = (uint32_t)(Numa.Length & 0xFFFFFFFFULL);
      Mem.LengthHigh      = (uint32_t)((Numa.Length >> 32) & 0xFFFFFFFFULL);
      Mem.Flags           = 1U; /* Enabled */
      if (Numa.DomainType == XFERLIST_NUMA_DOMAIN_CXL) {
        Mem.Flags |= 2U; /* Hot Pluggable */
      }
      SfiMemCopy(OutBuf + Off, &Mem, sizeof(Mem));
      Off += (uint32_t)sizeof(Mem);
      SubCount++;
    }
  }

  if (SubCount == 0U) {
    return SFI_STATUS_NOT_FOUND;
  }

  SratHdr.Header.Length = Off;
  SfiMemCopy(OutBuf, &SratHdr.Header, sizeof(SratHdr.Header));
  AcpiFinalizeChecksum(OutBuf, Off);
  *OutLen = Off;
  return SFI_SUCCESS;
}

/* --------------------------------------------------------------------------
 * Freestanding ACPI 6.4 AML Bytecode Emitter (Zero Heap, Zero Libc)
 * -------------------------------------------------------------------------- */
typedef struct {
  uint8_t  *Buf;
  uint32_t Cap;
  uint32_t Len;
  bool     Overflow;
} AML_BUF;

static void
AmlInit (
  AML_BUF  *A,
  uint8_t  *Storage,
  uint32_t Cap
  )
{
  A->Buf      = Storage;
  A->Cap      = Cap;
  A->Len      = 0U;
  A->Overflow = false;
}

static void
AmlPutU8 (
  AML_BUF *A,
  uint8_t Val
  )
{
  if (A->Len < A->Cap) {
    A->Buf[A->Len++] = Val;
  } else {
    A->Overflow = true;
  }
}

static void
AmlPutBytes (
  AML_BUF       *A,
  const uint8_t *Data,
  uint32_t      Size
  )
{
  if (Size <= A->Cap - A->Len) {
    SfiMemCopy(A->Buf + A->Len, Data, Size);
    A->Len += Size;
  } else {
    A->Overflow = true;
  }
}

static void
AmlPutPkgLen (
  AML_BUF  *A,
  uint32_t BodyLen
  )
{
  uint32_t Total;

  if (BodyLen + 1U <= 0x3FU) {
    AmlPutU8(A, (uint8_t)(BodyLen + 1U));
  } else if (BodyLen + 2U <= 0x0FFFU) {
    Total = BodyLen + 2U;
    AmlPutU8(A, (uint8_t)(0x40U | (Total & 0x0FU)));
    AmlPutU8(A, (uint8_t)((Total >> 4) & 0xFFU));
  } else if (BodyLen + 3U <= 0x0FFFFFU) {
    Total = BodyLen + 3U;
    AmlPutU8(A, (uint8_t)(0x80U | (Total & 0x0FU)));
    AmlPutU8(A, (uint8_t)((Total >> 4) & 0xFFU));
    AmlPutU8(A, (uint8_t)((Total >> 12) & 0xFFU));
  } else {
    A->Overflow = true;
  }
}

static void
AmlPutNameSeg (
  AML_BUF    *A,
  const char *Seg,
  uint32_t   SegLen
  )
{
  uint32_t Idx;
  uint8_t  Out[4];

  for (Idx = 0U; Idx < 4U; Idx++) {
    char Ch;

    Ch = (Idx < SegLen) ? Seg[Idx] : '_';
    if (Ch >= 'a' && Ch <= 'z') {
      Ch = (char)(Ch - 'a' + 'A');
    }
    Out[Idx] = (uint8_t)Ch;
  }
  AmlPutBytes(A, Out, 4U);
}

static bool
AmlPutNamePath (
  AML_BUF    *A,
  const char *Path
  )
{
  const char *SegStarts[8];
  uint32_t   SegLens[8];
  uint32_t   SegCount;
  const char *P;
  uint32_t   Idx;

  if (Path == NULL || Path[0] == '\0') {
    return false;
  }

  P = Path;
  if (*P == '\\') {
    AmlPutU8(A, 0x5CU);
    P++;
  }

  SegCount = 0U;
  while (*P != '\0' && SegCount < 8U) {
    const char *Start;
    uint32_t   Len;

    Start = P;
    Len   = 0U;
    while (*P != '\0' && *P != '.') {
      P++;
      Len++;
    }
    if (Len == 0U || Len > 4U) {
      return false;
    }
    SegStarts[SegCount] = Start;
    SegLens[SegCount]   = Len;
    SegCount++;
    if (*P == '.') {
      P++;
    }
  }

  if (SegCount == 0U || *P != '\0') {
    return false;
  }

  if (SegCount == 2U) {
    AmlPutU8(A, 0x2EU); /* DualNamePrefix */
  } else if (SegCount > 2U) {
    AmlPutU8(A, 0x2FU); /* MultiNamePrefix */
    AmlPutU8(A, (uint8_t)SegCount);
  }
  for (Idx = 0U; Idx < SegCount; Idx++) {
    AmlPutNameSeg(A, SegStarts[Idx], SegLens[Idx]);
  }
  return !A->Overflow;
}

static void
AmlPutInt (
  AML_BUF  *A,
  uint32_t Val
  )
{
  if (Val == 0U) {
    AmlPutU8(A, 0x00U); /* ZeroOp */
  } else if (Val == 1U) {
    AmlPutU8(A, 0x01U); /* OneOp */
  } else if (Val <= 0xFFU) {
    AmlPutU8(A, 0x0AU); /* BytePrefix */
    AmlPutU8(A, (uint8_t)Val);
  } else if (Val <= 0xFFFFU) {
    AmlPutU8(A, 0x0BU); /* WordPrefix */
    AmlPutU8(A, (uint8_t)(Val & 0xFFU));
    AmlPutU8(A, (uint8_t)((Val >> 8) & 0xFFU));
  } else {
    AmlPutU8(A, 0x0CU); /* DWordPrefix */
    AmlPutU8(A, (uint8_t)(Val & 0xFFU));
    AmlPutU8(A, (uint8_t)((Val >> 8) & 0xFFU));
    AmlPutU8(A, (uint8_t)((Val >> 16) & 0xFFU));
    AmlPutU8(A, (uint8_t)((Val >> 24) & 0xFFU));
  }
}

static void
AmlPutString (
  AML_BUF    *A,
  const char *Str
  )
{
  const char *S;
  uint32_t   Len;

  S   = (Str != NULL) ? Str : "";
  Len = (uint32_t)SfiStrLen(S);
  AmlPutU8(A, 0x0DU); /* StringPrefix */
  if (Len > 0U) {
    AmlPutBytes(A, (const uint8_t *)S, Len);
  }
  AmlPutU8(A, 0x00U);
}

static void
AmlPutPackage (
  AML_BUF       *A,
  uint8_t       NumElements,
  const uint8_t *ElemsBuf,
  uint32_t      ElemsLen
  )
{
  AmlPutU8(A, 0x12U); /* PackageOp */
  AmlPutPkgLen(A, 1U + ElemsLen);
  AmlPutU8(A, NumElements);
  AmlPutBytes(A, ElemsBuf, ElemsLen);
}

static void
AmlPutKvStr (
  AML_BUF    *A,
  const char *Key,
  const char *Val
  )
{
  uint8_t Tmp[96];
  AML_BUF Sub;

  AmlInit(&Sub, Tmp, (uint32_t)sizeof(Tmp));
  AmlPutString(&Sub, Key);
  AmlPutString(&Sub, Val);
  if (Sub.Overflow) {
    A->Overflow = true;
    return;
  }
  AmlPutPackage(A, 2U, Sub.Buf, Sub.Len);
}

static void
AmlPutKvInt (
  AML_BUF    *A,
  const char *Key,
  uint32_t   Val
  )
{
  uint8_t Tmp[64];
  AML_BUF Sub;

  AmlInit(&Sub, Tmp, (uint32_t)sizeof(Tmp));
  AmlPutString(&Sub, Key);
  AmlPutInt(&Sub, Val);
  if (Sub.Overflow) {
    A->Overflow = true;
    return;
  }
  AmlPutPackage(A, 2U, Sub.Buf, Sub.Len);
}

static void
AmlPutDsdName (
  AML_BUF       *A,
  uint8_t       PropCount,
  const uint8_t *PropsBuf,
  uint32_t      PropsLen
  )
{
  /* ACPI _DSD Device Properties UUID: daffd814-6eba-4d8c-8a91-bc9bbf4aa301 */
  static const uint8_t DsdUuidBuf[20] = {
    0x11U, 0x13U, 0x0AU, 0x10U,
    0x14U, 0xD8U, 0xFFU, 0xDAU, 0xBAU, 0x6EU, 0x8CU, 0x4DU,
    0x8AU, 0x91U, 0xBCU, 0x9BU, 0xBFU, 0x4AU, 0xA3U, 0x01U
  };
  uint8_t OuterTmp[512];
  AML_BUF Outer;

  AmlInit(&Outer, OuterTmp, (uint32_t)sizeof(OuterTmp));
  AmlPutBytes(&Outer, DsdUuidBuf, (uint32_t)sizeof(DsdUuidBuf));
  AmlPutPackage(&Outer, PropCount, PropsBuf, PropsLen);
  if (Outer.Overflow) {
    A->Overflow = true;
    return;
  }

  AmlPutU8(A, 0x08U); /* NameOp */
  AmlPutNameSeg(A, "_DSD", 4U);
  AmlPutPackage(A, 2U, Outer.Buf, Outer.Len);
}

static void
AmlPutPortDsd (
  AML_BUF                            *A,
  const XFERLIST_PCIE_ROOT_PORT_DESC *Port
  )
{
  uint8_t    PropsTmp[320];
  AML_BUF    Props;
  const char *Desig;

  AmlInit(&Props, PropsTmp, (uint32_t)sizeof(PropsTmp));
  Desig = (Port->SlotDesignation[0] != '\0') ? Port->SlotDesignation : "PCIE_SLOT";
  AmlPutKvStr(&Props, "opensfi,slot-designation", Desig);
  AmlPutKvInt(&Props, "opensfi,slot-number", (uint32_t)Port->PhysicalSlotNumber);
  AmlPutKvInt(&Props, "opensfi,max-gen", (uint32_t)Port->MaxSpeedGen);
  AmlPutKvInt(&Props, "opensfi,max-width", (uint32_t)Port->MaxLinkWidth);
  AmlPutKvInt(
    &Props,
    "opensfi,cxl-capable",
    ((Port->Flags & XFERLIST_PCIE_PORT_FLAG_CXL) != 0U) ? 1U : 0U
    );
  if (Props.Overflow) {
    A->Overflow = true;
    return;
  }
  AmlPutDsdName(A, 5U, Props.Buf, Props.Len);
}

static void
AmlFormatRpName (
  uint32_t Idx,
  char     NameOut[5]
  )
{
  static const char Hex[17] = "0123456789ABCDEF";

  NameOut[0] = 'R';
  NameOut[1] = 'P';
  NameOut[2] = Hex[(Idx >> 4) & 0x0FU];
  NameOut[3] = Hex[Idx & 0x0FU];
  NameOut[4] = '\0';
}

static void
AmlEmitProvenanceDevice (
  AML_BUF                             *RootAml,
  const XFERLIST_UPCI_PROVENANCE_DESC *Prov,
  uint32_t                            PortCount
  )
{
  uint8_t    DevTmp[512];
  uint8_t    PropsTmp[384];
  AML_BUF    Dev;
  AML_BUF    Props;
  uint8_t    ScopeTmp[560];
  AML_BUF    Scope;
  const char *SrcName;

  if (Prov->PolicySource == XFERLIST_UPCI_SOURCE_DYNAMIC_WIRE) {
    SrcName = "DYNAMIC_WIRE";
  } else if (Prov->PolicySource == XFERLIST_UPCI_SOURCE_DEGRADED_FALLBACK) {
    SrcName = "DEGRADED_FALLBACK";
  } else {
    SrcName = "STATIC_FALLBACK";
  }

  AmlInit(&Props, PropsTmp, (uint32_t)sizeof(PropsTmp));
  AmlPutKvStr(&Props, "compatible", "ocp,opensfi-policy");
  AmlPutKvStr(&Props, "opensfi,board-name", Prov->BoardName);
  AmlPutKvStr(&Props, "opensfi,policy-source", SrcName);
  AmlPutKvInt(&Props, "opensfi,wire-crc32", Prov->WireCrc32);
  AmlPutKvInt(&Props, "opensfi,slot-count", PortCount);
  AmlPutKvInt(
    &Props,
    "opensfi,authenticated",
    ((Prov->Flags & XFERLIST_UPCI_FLAG_AUTHENTICATED) != 0U) ? 1U : 0U
    );

  AmlInit(&Dev, DevTmp, (uint32_t)sizeof(DevTmp));
  AmlPutNameSeg(&Dev, "OSFI", 4U);
  AmlPutU8(&Dev, 0x08U); /* Name (_HID, "PRP0001") */
  AmlPutNameSeg(&Dev, "_HID", 4U);
  AmlPutString(&Dev, "PRP0001");
  AmlPutU8(&Dev, 0x08U); /* Name (_UID, 0) */
  AmlPutNameSeg(&Dev, "_UID", 4U);
  AmlPutInt(&Dev, 0U);
  AmlPutU8(&Dev, 0x08U); /* Name (_STA, 0x0F) */
  AmlPutNameSeg(&Dev, "_STA", 4U);
  AmlPutInt(&Dev, 0x0FU);
  AmlPutDsdName(&Dev, 6U, Props.Buf, Props.Len);

  AmlInit(&Scope, ScopeTmp, (uint32_t)sizeof(ScopeTmp));
  AmlPutNamePath(&Scope, "\\_SB");
  AmlPutU8(&Scope, 0x5BU);
  AmlPutU8(&Scope, 0x82U); /* DeviceOp */
  AmlPutPkgLen(&Scope, Dev.Len);
  AmlPutBytes(&Scope, Dev.Buf, Dev.Len);

  if (Props.Overflow || Dev.Overflow || Scope.Overflow) {
    RootAml->Overflow = true;
    return;
  }

  AmlPutU8(RootAml, 0x10U); /* ScopeOp */
  AmlPutPkgLen(RootAml, Scope.Len);
  AmlPutBytes(RootAml, Scope.Buf, Scope.Len);
}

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
  )
{
  OPENSFI_ACPI_HEADER Hdr;
  AML_BUF             RootAml;
  uint32_t            Idx;
  uint32_t            EnabledCount;
  uint32_t            TotalLen;

  if (OutBuf == NULL || OutLen == NULL ||
      OutCap < (uint32_t)sizeof(OPENSFI_ACPI_HEADER) + 32U) {
    return SFI_STATUS_INVALID_PARAMETER;
  }
  if (EntryCount > 0U && Entries == NULL) {
    return SFI_STATUS_INVALID_PARAMETER;
  }
  if (Mode != OPENSFI_ACPI_SSDT_DEFINE_DEVICES &&
      Mode != OPENSFI_ACPI_SSDT_EXTEND_EXISTING) {
    return SFI_STATUS_INVALID_PARAMETER;
  }

  AcpiInitHeader(&Hdr, 0x54445353U, 2U, "SFIPCIE "); /* 'SSDT' */
  AmlInit(
    &RootAml,
    OutBuf + sizeof(OPENSFI_ACPI_HEADER),
    OutCap - (uint32_t)sizeof(OPENSFI_ACPI_HEADER)
    );

  EnabledCount = 0U;
  for (Idx = 0U; Idx < EntryCount; Idx++) {
    if ((Entries[Idx].Port.Flags & XFERLIST_PCIE_PORT_FLAG_ENABLED) != 0U) {
      EnabledCount++;
    }
  }

  if (Prov != NULL) {
    AmlEmitProvenanceDevice(&RootAml, Prov, EnabledCount);
  }

  if (Mode == OPENSFI_ACPI_SSDT_DEFINE_DEVICES) {
    for (Idx = 0U; Idx < EntryCount; Idx++) {
      const XFERLIST_PCIE_ROOT_PORT_DESC *P;
      const char                         *ScopeStr;
      uint8_t                            DevTmp[448];
      uint8_t                            ScopeTmp[512];
      AML_BUF                            Dev;
      AML_BUF                            Scope;
      char                               RpName[5];
      uint32_t                           AdrVal;

      P = &Entries[Idx].Port;
      if ((P->Flags & XFERLIST_PCIE_PORT_FLAG_ENABLED) == 0U) {
        continue;
      }

      ScopeStr = (Entries[Idx].ScopePath[0] != '\0')
                   ? Entries[Idx].ScopePath
                   : ((DefaultRootScope != NULL && DefaultRootScope[0] != '\0')
                        ? DefaultRootScope
                        : "\\_SB.PCI0");
      AmlFormatRpName(Idx, RpName);
      AdrVal = ((uint32_t)P->Device << 16) | (uint32_t)P->Function;

      AmlInit(&Dev, DevTmp, (uint32_t)sizeof(DevTmp));
      AmlPutNameSeg(&Dev, RpName, 4U);
      AmlPutU8(&Dev, 0x08U); /* Name (_ADR, ...) */
      AmlPutNameSeg(&Dev, "_ADR", 4U);
      AmlPutInt(&Dev, AdrVal);
      if (P->PhysicalSlotNumber > 0U) {
        AmlPutU8(&Dev, 0x08U); /* Name (_SUN, ...) */
        AmlPutNameSeg(&Dev, "_SUN", 4U);
        AmlPutInt(&Dev, (uint32_t)P->PhysicalSlotNumber);
      }
      AmlPutU8(&Dev, 0x08U); /* Name (_STA, 0x0F) */
      AmlPutNameSeg(&Dev, "_STA", 4U);
      AmlPutInt(&Dev, 0x0FU);
      AmlPutPortDsd(&Dev, P);

      AmlInit(&Scope, ScopeTmp, (uint32_t)sizeof(ScopeTmp));
      if (!AmlPutNamePath(&Scope, ScopeStr)) {
        return SFI_STATUS_INVALID_PARAMETER;
      }
      AmlPutU8(&Scope, 0x5BU);
      AmlPutU8(&Scope, 0x82U); /* DeviceOp */
      AmlPutPkgLen(&Scope, Dev.Len);
      AmlPutBytes(&Scope, Dev.Buf, Dev.Len);

      if (Dev.Overflow || Scope.Overflow) {
        return SFI_STATUS_BUFFER_TOO_SMALL;
      }

      AmlPutU8(&RootAml, 0x10U); /* ScopeOp */
      AmlPutPkgLen(&RootAml, Scope.Len);
      AmlPutBytes(&RootAml, Scope.Buf, Scope.Len);
    }
  } else {
    for (Idx = 0U; Idx < EntryCount; Idx++) {
      const XFERLIST_PCIE_ROOT_PORT_DESC *P;
      uint8_t                            ScopeTmp[448];
      AML_BUF                            Scope;

      P = &Entries[Idx].Port;
      if ((P->Flags & XFERLIST_PCIE_PORT_FLAG_ENABLED) == 0U ||
          Entries[Idx].ScopePath[0] == '\0') {
        continue;
      }

      AmlInit(&Scope, ScopeTmp, (uint32_t)sizeof(ScopeTmp));
      if (!AmlPutNamePath(&Scope, Entries[Idx].ScopePath)) {
        return SFI_STATUS_INVALID_PARAMETER;
      }
      AmlPutPortDsd(&Scope, P);
      if (Scope.Overflow) {
        return SFI_STATUS_BUFFER_TOO_SMALL;
      }

      AmlPutU8(&RootAml, 0x10U); /* ScopeOp */
      AmlPutPkgLen(&RootAml, Scope.Len);
      AmlPutBytes(&RootAml, Scope.Buf, Scope.Len);
    }
  }

  if (RootAml.Overflow) {
    return SFI_STATUS_BUFFER_TOO_SMALL;
  }
  if (RootAml.Len == 0U) {
    return SFI_STATUS_NOT_FOUND;
  }

  TotalLen   = (uint32_t)sizeof(OPENSFI_ACPI_HEADER) + RootAml.Len;
  Hdr.Length = TotalLen;
  SfiMemCopy(OutBuf, &Hdr, sizeof(Hdr));
  AcpiFinalizeChecksum(OutBuf, TotalLen);
  *OutLen = TotalLen;
  return SFI_SUCCESS;
}

static const char *
PeriphTypeName (
  uint8_t PType
  )
{
  switch (PType) {
    case UPCI_PERIPH_TYPE_UART:            return "uart";
    case UPCI_PERIPH_TYPE_I2C_CONTROLLER:  return "i2c-controller";
    case UPCI_PERIPH_TYPE_I2C_DEVICE:      return "i2c-device";
    case UPCI_PERIPH_TYPE_GPIO_CONTROLLER: return "gpio-controller";
    case UPCI_PERIPH_TYPE_SPI_CONTROLLER:  return "spi-controller";
    default:                               return "unknown";
  }
}

static void
AmlFormatDevName (
  char     Prefix0,
  char     Prefix1,
  uint32_t Idx,
  char     NameOut[5]
  )
{
  static const char Hex[17] = "0123456789ABCDEF";

  NameOut[0] = Prefix0;
  NameOut[1] = Prefix1;
  NameOut[2] = Hex[(Idx >> 4) & 0x0FU];
  NameOut[3] = Hex[Idx & 0x0FU];
  NameOut[4] = '\0';
}

static void
AmlPutBuffer (
  AML_BUF       *A,
  const uint8_t *Data,
  uint32_t      DataLen
  )
{
  uint8_t SizeTmp[8];
  AML_BUF SizeBuf;

  AmlInit(&SizeBuf, SizeTmp, (uint32_t)sizeof(SizeTmp));
  AmlPutInt(&SizeBuf, DataLen);
  if (SizeBuf.Overflow) {
    A->Overflow = true;
    return;
  }
  AmlPutU8(A, 0x11U); /* BufferOp */
  AmlPutPkgLen(A, SizeBuf.Len + DataLen);
  AmlPutBytes(A, SizeBuf.Buf, SizeBuf.Len);
  AmlPutBytes(A, Data, DataLen);
}

static void
AmlPutCrsMmioIrq (
  AML_BUF  *A,
  uint32_t Base32,
  uint32_t Len32,
  uint32_t IrqGsi,
  uint16_t Flags
  )
{
  uint8_t  Crs[32];
  uint32_t Pos;

  Pos = 0U;
  /* ACPI 6.4 Memory32Fixed (Large tag 0x86, length 9, ReadWrite=1) */
  Crs[Pos++] = 0x86U;
  Crs[Pos++] = 0x09U;
  Crs[Pos++] = 0x00U;
  Crs[Pos++] = 0x01U;
  Crs[Pos++] = (uint8_t)(Base32 & 0xFFU);
  Crs[Pos++] = (uint8_t)((Base32 >> 8) & 0xFFU);
  Crs[Pos++] = (uint8_t)((Base32 >> 16) & 0xFFU);
  Crs[Pos++] = (uint8_t)((Base32 >> 24) & 0xFFU);
  Crs[Pos++] = (uint8_t)(Len32 & 0xFFU);
  Crs[Pos++] = (uint8_t)((Len32 >> 8) & 0xFFU);
  Crs[Pos++] = (uint8_t)((Len32 >> 16) & 0xFFU);
  Crs[Pos++] = (uint8_t)((Len32 >> 24) & 0xFFU);

  if (IrqGsi > 0U) {
    uint8_t IrqFlags;

    IrqFlags = 0x01U | 0x08U; /* ResourceConsumer | Shared */
    if ((Flags & UPCI_PERIPH_FLAG_IRQ_EDGE) != 0U) {
      IrqFlags |= 0x02U;
    }
    if ((Flags & UPCI_PERIPH_FLAG_IRQ_ACTIVE_LOW) != 0U) {
      IrqFlags |= 0x04U;
    }
    /* ACPI 6.4 Extended Interrupt Descriptor (Large tag 0x89, length 6) */
    Crs[Pos++] = 0x89U;
    Crs[Pos++] = 0x06U;
    Crs[Pos++] = 0x00U;
    Crs[Pos++] = IrqFlags;
    Crs[Pos++] = 0x01U;
    Crs[Pos++] = (uint8_t)(IrqGsi & 0xFFU);
    Crs[Pos++] = (uint8_t)((IrqGsi >> 8) & 0xFFU);
    Crs[Pos++] = (uint8_t)((IrqGsi >> 16) & 0xFFU);
    Crs[Pos++] = (uint8_t)((IrqGsi >> 24) & 0xFFU);
  }

  /* EndTag (Small tag 0x79, checksum 0 = ignored) */
  Crs[Pos++] = 0x79U;
  Crs[Pos++] = 0x00U;

  AmlPutU8(A, 0x08U); /* NameOp */
  AmlPutNameSeg(A, "_CRS", 4U);
  AmlPutBuffer(A, Crs, Pos);
}

SFIStatus
OpenSfiBuildAcpiBoardPeripheralsSsdt (
  const XFERLIST_HEADER *Header,
  uint8_t               *OutBuf,
  uint32_t              OutCap,
  uint32_t              *OutLen
  )
{
  OPENSFI_ACPI_HEADER Hdr;
  AML_BUF             RootAml;
  XFERLIST_ITERATOR   Iter;
  uint32_t            TagId;
  const void          *Payload;
  uint32_t            PayloadSize;
  uint32_t            PeriphIdx;
  uint32_t            GpioCount;
  uint32_t            GpioFirstPin;
  char                GpioFirstNet[24];
  uint32_t            VextCount;
  uint32_t            VextTotalBytes;
  uint32_t            VextFirstVid;
  uint32_t            TotalLen;

  if (Header == NULL || OutBuf == NULL || OutLen == NULL ||
      OutCap < (uint32_t)sizeof(OPENSFI_ACPI_HEADER) + 32U) {
    return SFI_STATUS_INVALID_PARAMETER;
  }

  AcpiInitHeader(&Hdr, 0x54445353U, 2U, "SFIPERIP"); /* 'SSDT' */
  AmlInit(
    &RootAml,
    OutBuf + sizeof(OPENSFI_ACPI_HEADER),
    OutCap - (uint32_t)sizeof(OPENSFI_ACPI_HEADER)
    );

  PeriphIdx      = 0U;
  GpioCount      = 0U;
  GpioFirstPin   = 0U;
  SfiMemZero(GpioFirstNet, sizeof(GpioFirstNet));
  VextCount      = 0U;
  VextTotalBytes = 0U;
  VextFirstVid   = 0U;

  if (XferListIterInit(Header, &Iter) != SFI_SUCCESS) {
    return SFI_STATUS_INVALID_FORMAT;
  }

  while (XferListIterNext(&Iter, &TagId, &Payload, &PayloadSize)) {
    if (TagId == XFERLIST_TAG_BOARD_PERIPHERAL &&
        PayloadSize >= sizeof(XFERLIST_BOARD_PERIPHERAL_DESC)) {
      XFERLIST_BOARD_PERIPHERAL_DESC Bp;
      uint8_t                        PropsTmp[384];
      uint8_t                        DevTmp[512];
      uint8_t                        ScopeTmp[560];
      AML_BUF                        Props;
      AML_BUF                        Dev;
      AML_BUF                        Scope;
      char                           DevName[5];
      const char                     *HidStr;
      const char                     *CompatStr;
      const char                     *LabelStr;
      uint8_t                        PropCount;

      SfiMemCopy(&Bp, Payload, sizeof(Bp));
      if ((Bp.Flags & UPCI_PERIPH_FLAG_ENABLED) == 0U) {
        continue;
      }

      Bp.AcpiHid[sizeof(Bp.AcpiHid) - 1U]       = '\0';
      Bp.Compatible[sizeof(Bp.Compatible) - 1U] = '\0';
      Bp.Label[sizeof(Bp.Label) - 1U]           = '\0';

      HidStr    = (Bp.AcpiHid[0] != '\0') ? Bp.AcpiHid : "PRP0001";
      CompatStr = (Bp.Compatible[0] != '\0') ? Bp.Compatible : "ocp,opensfi-peripheral";
      LabelStr  = (Bp.Label[0] != '\0') ? Bp.Label : "BOARD_PERIPH";

      AmlFormatDevName('B', 'P', PeriphIdx, DevName);
      AmlInit(&Props, PropsTmp, (uint32_t)sizeof(PropsTmp));
      AmlPutKvStr(&Props, "compatible", CompatStr);
      AmlPutKvStr(&Props, "opensfi,periph-type", PeriphTypeName(Bp.PeripheralType));
      AmlPutKvStr(&Props, "opensfi,label", LabelStr);
      AmlPutKvInt(&Props, "opensfi,bus-index", (uint32_t)Bp.BusIndex);
      AmlPutKvInt(&Props, "opensfi,bus-addr", (uint32_t)Bp.BusAddress);
      AmlPutKvInt(&Props, "opensfi,clock-hz", Bp.ClockFreqHz);
      PropCount = 6U;

      AmlInit(&Dev, DevTmp, (uint32_t)sizeof(DevTmp));
      AmlPutNameSeg(&Dev, DevName, 4U);
      AmlPutU8(&Dev, 0x08U); /* Name (_HID, ...) */
      AmlPutNameSeg(&Dev, "_HID", 4U);
      AmlPutString(&Dev, HidStr);
      AmlPutU8(&Dev, 0x08U); /* Name (_UID, ...) */
      AmlPutNameSeg(&Dev, "_UID", 4U);
      AmlPutInt(&Dev, (uint32_t)Bp.InstanceUid);
      AmlPutU8(&Dev, 0x08U); /* Name (_STA, 0x0F) */
      AmlPutNameSeg(&Dev, "_STA", 4U);
      AmlPutInt(&Dev, 0x0FU);
      if ((Bp.Flags & UPCI_PERIPH_FLAG_MMIO) != 0U &&
          Bp.BaseAddress != 0ULL &&
          Bp.BaseAddress <= 0xFFFFFFFFULL &&
          Bp.AddressLength > 0U) {
        AmlPutCrsMmioIrq(
          &Dev,
          (uint32_t)Bp.BaseAddress,
          Bp.AddressLength,
          Bp.IrqGsi,
          Bp.Flags
          );
      }
      AmlPutDsdName(&Dev, PropCount, Props.Buf, Props.Len);

      AmlInit(&Scope, ScopeTmp, (uint32_t)sizeof(ScopeTmp));
      AmlPutNamePath(&Scope, "\\_SB");
      AmlPutU8(&Scope, 0x5BU);
      AmlPutU8(&Scope, 0x82U); /* DeviceOp */
      AmlPutPkgLen(&Scope, Dev.Len);
      AmlPutBytes(&Scope, Dev.Buf, Dev.Len);

      if (Props.Overflow || Dev.Overflow || Scope.Overflow) {
        return SFI_STATUS_BUFFER_TOO_SMALL;
      }

      AmlPutU8(&RootAml, 0x10U); /* ScopeOp */
      AmlPutPkgLen(&RootAml, Scope.Len);
      AmlPutBytes(&RootAml, Scope.Buf, Scope.Len);
      PeriphIdx++;
    } else if (TagId == XFERLIST_TAG_GPIO_MAP &&
               PayloadSize >= sizeof(XFERLIST_GPIO_PIN_DESC)) {
      XFERLIST_GPIO_PIN_DESC Gpio;

      SfiMemCopy(&Gpio, Payload, sizeof(Gpio));
      if (GpioCount == 0U) {
        GpioFirstPin = (uint32_t)Gpio.PinNumber;
        SfiStrnCopy(GpioFirstNet, Gpio.NetName, sizeof(GpioFirstNet));
      }
      GpioCount++;
    } else if (TagId >= XFERLIST_TAG_VENDOR_MIN &&
               TagId <= XFERLIST_TAG_VENDOR_MAX &&
               PayloadSize >= sizeof(UPCI_WIRE_VENDOR_EXT_HEADER)) {
      UPCI_WIRE_VENDOR_EXT_HEADER Vhdr;

      SfiMemCopy(&Vhdr, Payload, sizeof(Vhdr));
      if (VextCount == 0U) {
        VextFirstVid = (uint32_t)Vhdr.PciVendorID;
      }
      VextTotalBytes += Vhdr.DataLength;
      VextCount++;
    }
  }

  if (GpioCount > 0U) {
    uint8_t PropsTmp[256];
    uint8_t DevTmp[384];
    uint8_t ScopeTmp[432];
    AML_BUF Props;
    AML_BUF Dev;
    AML_BUF Scope;

    AmlInit(&Props, PropsTmp, (uint32_t)sizeof(PropsTmp));
    AmlPutKvStr(&Props, "compatible", "ocp,opensfi-gpio-map");
    AmlPutKvInt(&Props, "opensfi,gpio-count", GpioCount);
    AmlPutKvInt(&Props, "opensfi,first-pin", GpioFirstPin);
    AmlPutKvStr(&Props, "opensfi,first-net", (GpioFirstNet[0] != '\0') ? GpioFirstNet : "GPIO0");

    AmlInit(&Dev, DevTmp, (uint32_t)sizeof(DevTmp));
    AmlPutNameSeg(&Dev, "GP00", 4U);
    AmlPutU8(&Dev, 0x08U);
    AmlPutNameSeg(&Dev, "_HID", 4U);
    AmlPutString(&Dev, "PRP0001");
    AmlPutU8(&Dev, 0x08U);
    AmlPutNameSeg(&Dev, "_UID", 4U);
    AmlPutInt(&Dev, 0U);
    AmlPutU8(&Dev, 0x08U);
    AmlPutNameSeg(&Dev, "_STA", 4U);
    AmlPutInt(&Dev, 0x0FU);
    AmlPutDsdName(&Dev, 4U, Props.Buf, Props.Len);

    AmlInit(&Scope, ScopeTmp, (uint32_t)sizeof(ScopeTmp));
    AmlPutNamePath(&Scope, "\\_SB");
    AmlPutU8(&Scope, 0x5BU);
    AmlPutU8(&Scope, 0x82U);
    AmlPutPkgLen(&Scope, Dev.Len);
    AmlPutBytes(&Scope, Dev.Buf, Dev.Len);

    if (Props.Overflow || Dev.Overflow || Scope.Overflow) {
      return SFI_STATUS_BUFFER_TOO_SMALL;
    }

    AmlPutU8(&RootAml, 0x10U);
    AmlPutPkgLen(&RootAml, Scope.Len);
    AmlPutBytes(&RootAml, Scope.Buf, Scope.Len);
  }

  if (VextCount > 0U) {
    uint8_t PropsTmp[256];
    uint8_t DevTmp[384];
    uint8_t ScopeTmp[432];
    AML_BUF Props;
    AML_BUF Dev;
    AML_BUF Scope;

    AmlInit(&Props, PropsTmp, (uint32_t)sizeof(PropsTmp));
    AmlPutKvStr(&Props, "compatible", "ocp,opensfi-vendor-ext");
    AmlPutKvInt(&Props, "opensfi,tier1-ext-count", VextCount);
    AmlPutKvInt(&Props, "opensfi,tier1-total-bytes", VextTotalBytes);
    AmlPutKvInt(&Props, "opensfi,first-vendor-id", VextFirstVid);

    AmlInit(&Dev, DevTmp, (uint32_t)sizeof(DevTmp));
    AmlPutNameSeg(&Dev, "VEXT", 4U);
    AmlPutU8(&Dev, 0x08U);
    AmlPutNameSeg(&Dev, "_HID", 4U);
    AmlPutString(&Dev, "PRP0001");
    AmlPutU8(&Dev, 0x08U);
    AmlPutNameSeg(&Dev, "_UID", 4U);
    AmlPutInt(&Dev, 0U);
    AmlPutU8(&Dev, 0x08U);
    AmlPutNameSeg(&Dev, "_STA", 4U);
    AmlPutInt(&Dev, 0x0FU);
    AmlPutDsdName(&Dev, 4U, Props.Buf, Props.Len);

    AmlInit(&Scope, ScopeTmp, (uint32_t)sizeof(ScopeTmp));
    AmlPutNamePath(&Scope, "\\_SB");
    AmlPutU8(&Scope, 0x5BU);
    AmlPutU8(&Scope, 0x82U);
    AmlPutPkgLen(&Scope, Dev.Len);
    AmlPutBytes(&Scope, Dev.Buf, Dev.Len);

    if (Props.Overflow || Dev.Overflow || Scope.Overflow) {
      return SFI_STATUS_BUFFER_TOO_SMALL;
    }

    AmlPutU8(&RootAml, 0x10U);
    AmlPutPkgLen(&RootAml, Scope.Len);
    AmlPutBytes(&RootAml, Scope.Buf, Scope.Len);
  }

  if (RootAml.Overflow) {
    return SFI_STATUS_BUFFER_TOO_SMALL;
  }
  if (RootAml.Len == 0U) {
    return SFI_STATUS_NOT_FOUND;
  }

  TotalLen   = (uint32_t)sizeof(OPENSFI_ACPI_HEADER) + RootAml.Len;
  Hdr.Length = TotalLen;
  SfiMemCopy(OutBuf, &Hdr, sizeof(Hdr));
  AcpiFinalizeChecksum(OutBuf, TotalLen);
  *OutLen = TotalLen;
  return SFI_SUCCESS;
}
