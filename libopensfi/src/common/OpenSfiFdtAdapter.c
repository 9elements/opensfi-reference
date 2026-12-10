/** @file
 *  Hardened Freestanding FDT-to-Transfer-List Adapter.
 *
 *  Translates Flattened Device Tree blobs into normative Firmware Handoff v2
 *  openSFI Transfer Entries (0x1003..0x1008). Respects #address-cells /
 *  #size-cells, filters status="disabled" nodes, uses zero-stack streaming
 *  emission to support arbitrarily high CPU core counts, and avoids unaligned UB.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include <opensfi/OpenSfiFdtAdapter.h>
#include "SfiMem.h"

#define FDT_TAG_BEGIN_NODE      0x00000001U
#define FDT_TAG_END_NODE        0x00000002U
#define FDT_TAG_PROP            0x00000003U
#define FDT_TAG_NOP             0x00000004U
#define FDT_TAG_END             0x00000009U

#define FDT_MAX_DEPTH           16U
#define FDT_MAX_MEM_TUPLES      8U

#pragma pack(push, 1)
typedef struct {
  uint32_t Magic;
  uint32_t TotalSize;
  uint32_t OffDtStruct;
  uint32_t OffDtStrings;
  uint32_t OffMemRsvmap;
  uint32_t Version;
  uint32_t LastCompVersion;
  uint32_t BootCpuidPhys;
  uint32_t SizeDtStrings;
  uint32_t SizeDtStruct;
} FDT_RAW_HEADER;

typedef struct {
  uint64_t Address;
  uint64_t Size;
} FDT_RSV_ENTRY;
#pragma pack(pop)

typedef enum {
  NodeKindOther = 0,
  NodeKindRoot,
  NodeKindMemory,
  NodeKindCpu,
  NodeKindGic,
  NodeKindGicIts,
  NodeKindPcie
} FDT_NODE_KIND;

typedef struct {
  FDT_NODE_KIND Kind;
  uint32_t      AddrCells;
  uint32_t      SizeCells;
  bool          Disabled;
} FDT_DEPTH_STATE;

static uint32_t
Swap32 (
  uint32_t V
  )
{
  return ((V >> 24) & 0x000000FFU) |
         ((V >> 8)  & 0x0000FF00U) |
         ((V << 8)  & 0x00FF0000U) |
         ((V << 24) & 0xFF000000U);
}

static uint64_t
Swap64 (
  uint64_t V
  )
{
  return ((uint64_t)Swap32((uint32_t)(V >> 32))) |
         (((uint64_t)Swap32((uint32_t)(V & 0xFFFFFFFFU))) << 32);
}

static uint64_t
ReadCells (
  const uint8_t *Ptr,
  uint32_t      Cells
  )
{
  if (Cells == 1U) {
    return (uint64_t)Swap32(SfiReadU32(Ptr));
  }
  return Swap64(SfiReadU64(Ptr));
}

static bool
IsStatusDisabled (
  const uint8_t *PropData,
  uint32_t      PropLen
  )
{
  const char *StatusStr;

  if (PropData == NULL || PropLen == 0U) {
    return false;
  }
  StatusStr = (const char *)PropData;
  if (SfiStrCmp(StatusStr, "okay") == 0 || SfiStrCmp(StatusStr, "ok") == 0) {
    return false;
  }
  return true;
}

#if defined(__GNUC__) || defined(__clang__)
#define SFI_FDT_NOINLINE __attribute__((__noinline__))
#else
#define SFI_FDT_NOINLINE
#endif

static SFI_FDT_NOINLINE SFIStatus
PopulateCpuEntriesFromFdt (
  const uint8_t *StructStart,
  const uint8_t *StructEnd,
  const char    *StringsPtr,
  uint32_t      SizeStrings,
  uint8_t       *OutBuf,
  uint32_t      ExpectedCpus
  )
{
  const uint8_t           *StructPtr;
  FDT_DEPTH_STATE         Stack[FDT_MAX_DEPTH];
  uint32_t                Depth;
  bool                    CurCpuValid;
  uint64_t                CurCpuMpidr;
  uint32_t                CurCpuNode;
  uint32_t                Emitted;
  XFERLIST_CPU_CORE_ENTRY Entry;

  SfiMemZero(Stack, sizeof(Stack));
  StructPtr   = StructStart;
  Depth       = 0U;
  CurCpuValid = false;
  CurCpuMpidr = 0ULL;
  CurCpuNode  = 0U;
  Emitted     = 0U;

  while ((size_t)(StructEnd - StructPtr) >= 4U && Emitted < ExpectedCpus) {
    uint32_t Tag;

    Tag = Swap32(SfiReadU32(StructPtr));
    StructPtr += 4;

    if (Tag == FDT_TAG_BEGIN_NODE) {
      const char    *Name;
      size_t        NameLen;
      FDT_NODE_KIND Kind;

      Name    = (const char *)StructPtr;
      NameLen = 0U;
      while (StructPtr + NameLen < StructEnd && Name[NameLen] != '\0') {
        NameLen++;
      }
      if (StructPtr + NameLen >= StructEnd) {
        return SFI_STATUS_INVALID_FORMAT;
      }
      StructPtr += SfiAlignUp32((uint32_t)NameLen + 1U, 4U);

      Kind = NodeKindOther;
      if (SfiStrnCmp(Name, "cpu@", 4U) == 0) {
        Kind        = NodeKindCpu;
        CurCpuValid = false;
        CurCpuMpidr = 0ULL;
        CurCpuNode  = 0U;
      }

      if (Depth < FDT_MAX_DEPTH) {
        Stack[Depth].Kind      = Kind;
        Stack[Depth].AddrCells = 2U;
        Stack[Depth].SizeCells = 2U;
        Stack[Depth].Disabled  = false;
      }
      Depth++;

    } else if (Tag == FDT_TAG_END_NODE) {
      if (Depth == 0U) {
        return SFI_STATUS_INVALID_FORMAT;
      }
      Depth--;
      if (Depth < FDT_MAX_DEPTH &&
          Stack[Depth].Kind == NodeKindCpu &&
          !Stack[Depth].Disabled &&
          CurCpuValid) {
        Entry.HardwareID = CurCpuMpidr;
        Entry.NumaNodeID = CurCpuNode;
        Entry.Flags      = (Emitted == 0U) ? 0x03U : 0x01U;
        SfiMemCopy(
          OutBuf + (size_t)Emitted * sizeof(Entry),
          &Entry,
          sizeof(Entry)
          );
        Emitted++;
        CurCpuValid = false;
      }

    } else if (Tag == FDT_TAG_PROP) {
      uint32_t      PropLen;
      uint32_t      NameOff;
      const uint8_t *PropData;
      const char    *PropName;

      if ((size_t)(StructEnd - StructPtr) < 8U) {
        return SFI_STATUS_INVALID_FORMAT;
      }
      PropLen = Swap32(SfiReadU32(StructPtr));
      NameOff = Swap32(SfiReadU32(StructPtr + 4));
      StructPtr += 8;

      if (PropLen > (uint32_t)(StructEnd - StructPtr) || NameOff >= SizeStrings) {
        return SFI_STATUS_INVALID_FORMAT;
      }
      PropData = StructPtr;
      PropName = StringsPtr + NameOff;
      StructPtr += SfiAlignUp32(PropLen, 4U);

      if (Depth == 0U || Depth > FDT_MAX_DEPTH) {
        continue;
      }

      if (SfiStrCmp(PropName, "status") == 0) {
        if (IsStatusDisabled(PropData, PropLen)) {
          Stack[Depth - 1U].Disabled = true;
        }
        continue;
      }

      if (SfiStrCmp(PropName, "device_type") == 0 && PropLen > 0U &&
          SfiStrCmp((const char *)PropData, "cpu") == 0) {
        if (Stack[Depth - 1U].Kind != NodeKindCpu) {
          Stack[Depth - 1U].Kind = NodeKindCpu;
          CurCpuValid = false;
          CurCpuMpidr = 0ULL;
          CurCpuNode  = 0U;
        }
        continue;
      }

      if (Stack[Depth - 1U].Kind == NodeKindCpu) {
        if (SfiStrCmp(PropName, "reg") == 0 && PropLen >= 4U) {
          CurCpuMpidr = (PropLen >= 8U) ? Swap64(SfiReadU64(PropData))
                                        : (uint64_t)Swap32(SfiReadU32(PropData));
          CurCpuValid = true;
        } else if (SfiStrCmp(PropName, "numa-node-id") == 0 && PropLen == 4U) {
          CurCpuNode = Swap32(SfiReadU32(PropData));
        }
      }

    } else if (Tag == FDT_TAG_NOP) {
      continue;
    } else if (Tag == FDT_TAG_END) {
      break;
    } else {
      return SFI_STATUS_INVALID_FORMAT;
    }
  }

  return SFI_SUCCESS;
}

bool
OpenSfiIsValidFdt (
  const void *FdtBase,
  uint32_t   MaxSize
  )
{
  FDT_RAW_HEADER Hdr;
  uint32_t       TotalSize;

  if (FdtBase == NULL || MaxSize < sizeof(FDT_RAW_HEADER)) {
    return false;
  }

  SfiMemCopy(&Hdr, FdtBase, sizeof(Hdr));
  if (Swap32(Hdr.Magic) != OPENSFI_FDT_MAGIC) {
    return false;
  }

  TotalSize = Swap32(Hdr.TotalSize);
  if (TotalSize < sizeof(FDT_RAW_HEADER) || TotalSize > MaxSize) {
    return false;
  }

  return true;
}

SFIStatus
OpenSfiSynthesizeFromFdt (
  const void          *FdtBase,
  uint32_t            FdtSize,
  XFERLIST_HEADER     *XferList,
  OPENSFI_FDT_SUMMARY *SummaryOut
  )
{
  FDT_RAW_HEADER                Hdr;
  const uint8_t                 *Base;
  const uint8_t                 *StructStart;
  const uint8_t                 *StructPtr;
  const uint8_t                 *StructEnd;
  const char                    *StringsPtr;
  uint32_t                      OffStruct;
  uint32_t                      SizeStruct;
  uint32_t                      OffStrings;
  uint32_t                      SizeStrings;
  uint32_t                      OffRsvMap;
  FDT_DEPTH_STATE               Stack[FDT_MAX_DEPTH];
  uint32_t                      Depth;
  XFERLIST_CPU_TOPOLOGY_HEADER  CpuHdr;
  XFERLIST_INTERRUPT_CTRL_DESC  IntcDesc;
  XFERLIST_PCIE_TOPOLOGY_HEADER PcieHdr;
  XFERLIST_PCIE_TOPOLOGY_HEADER CurPcieHdr;
  uint64_t                      CurMemBase[FDT_MAX_MEM_TUPLES];
  uint64_t                      CurMemSize[FDT_MAX_MEM_TUPLES];
  uint32_t                      CurMemCount;
  bool                          CurMemHasNuma;
  uint32_t                      CurMemNuma;
  bool                          HasGic;
  bool                          HasPcie;
  bool                          CurCpuValid;
  uint32_t                      CurCpuNode;
  uint32_t                      MemRegions;
  uint64_t                      MemBytes;
  uint32_t                      PlatMajor;
  uint32_t                      PlatMinor;
  uint32_t                      MaxSocket;
  SFIStatus                     Status;

  if (!OpenSfiIsValidFdt(FdtBase, FdtSize) || XferList == NULL) {
    return SFI_STATUS_INVALID_PARAMETER;
  }

  Base = (const uint8_t *)FdtBase;
  SfiMemCopy(&Hdr, Base, sizeof(Hdr));

  OffStruct   = Swap32(Hdr.OffDtStruct);
  SizeStruct  = Swap32(Hdr.SizeDtStruct);
  OffStrings  = Swap32(Hdr.OffDtStrings);
  SizeStrings = Swap32(Hdr.SizeDtStrings);
  OffRsvMap   = Swap32(Hdr.OffMemRsvmap);

  if (OffStruct > FdtSize || SizeStruct > FdtSize - OffStruct ||
      OffStrings > FdtSize || SizeStrings > FdtSize - OffStrings) {
    return SFI_STATUS_INVALID_FORMAT;
  }

  StructStart = Base + OffStruct;
  StructPtr   = StructStart;
  StructEnd   = StructStart + SizeStruct;
  StringsPtr  = (const char *)(Base + OffStrings);

  SfiMemZero(Stack, sizeof(Stack));
  SfiMemZero(&CpuHdr, sizeof(CpuHdr));
  SfiMemZero(&IntcDesc, sizeof(IntcDesc));
  SfiMemZero(&PcieHdr, sizeof(PcieHdr));
  SfiMemZero(&CurPcieHdr, sizeof(CurPcieHdr));

  Depth         = 0U;
  HasGic        = false;
  HasPcie       = false;
  CurCpuValid   = false;
  CurCpuNode    = 0U;
  CurMemCount   = 0U;
  CurMemHasNuma = false;
  CurMemNuma    = 0U;
  MemRegions    = 0U;
  MemBytes      = 0ULL;
  PlatMajor     = 0U;
  PlatMinor     = 0U;
  MaxSocket     = 0U;
  PcieHdr.EndBus    = 255U;
  CurPcieHdr.EndBus = 255U;

  /* 1. Process FDT memory reservation block */
  if (OffRsvMap > 0U && OffRsvMap + sizeof(FDT_RSV_ENTRY) <= FdtSize) {
    uint32_t RsvOff;
    FDT_RSV_ENTRY Rsv;

    RsvOff = OffRsvMap;
    while (RsvOff + sizeof(FDT_RSV_ENTRY) <= FdtSize) {
      SfiMemCopy(&Rsv, Base + RsvOff, sizeof(Rsv));
      if (Swap64(Rsv.Address) == 0ULL && Swap64(Rsv.Size) == 0ULL) {
        break;
      }
      if (Swap64(Rsv.Size) > 0ULL) {
        XferListAddResource(
          XferList,
          XferResourceReservedMemory,
          Swap64(Rsv.Address),
          Swap64(Rsv.Size),
          0x01U
          );
      }
      RsvOff += (uint32_t)sizeof(FDT_RSV_ENTRY);
    }
  }

  /* 2. Pass 1: traverse structure block, emit resources, count enabled CPUs */
  while ((size_t)(StructEnd - StructPtr) >= 4U) {
    uint32_t Tag;

    Tag = Swap32(SfiReadU32(StructPtr));
    StructPtr += 4;

    if (Tag == FDT_TAG_BEGIN_NODE) {
      const char    *Name;
      size_t        NameLen;
      FDT_NODE_KIND Kind;
      uint32_t      ParentAddrCells;
      uint32_t      ParentSizeCells;

      Name    = (const char *)StructPtr;
      NameLen = 0U;
      while (StructPtr + NameLen < StructEnd && Name[NameLen] != '\0') {
        NameLen++;
      }
      if (StructPtr + NameLen >= StructEnd) {
        return SFI_STATUS_INVALID_FORMAT;
      }
      StructPtr += SfiAlignUp32((uint32_t)NameLen + 1U, 4U);

      ParentAddrCells = (Depth > 0U && Depth <= FDT_MAX_DEPTH) ?
                        Stack[Depth - 1U].AddrCells : 2U;
      ParentSizeCells = (Depth > 0U && Depth <= FDT_MAX_DEPTH) ?
                        Stack[Depth - 1U].SizeCells : 2U;

      Kind = NodeKindOther;
      if (Depth == 0U && Name[0] == '\0') {
        Kind = NodeKindRoot;
      } else if (SfiStrnCmp(Name, "memory", 6U) == 0) {
        Kind          = NodeKindMemory;
        CurMemCount   = 0U;
        CurMemHasNuma = false;
        CurMemNuma    = 0U;
      } else if (SfiStrnCmp(Name, "cpu@", 4U) == 0) {
        Kind        = NodeKindCpu;
        CurCpuValid = false;
        CurCpuNode  = 0U;
      } else if (SfiStrCmp(Name, "its") == 0 || SfiStrnCmp(Name, "its@", 4U) == 0) {
        Kind = NodeKindGicIts;
      } else if (SfiStrStr(Name, "intc") != NULL || SfiStrStr(Name, "gic") != NULL) {
        Kind = NodeKindGic;
      } else if (SfiStrnCmp(Name, "pci", 3U) == 0) {
        Kind = NodeKindPcie;
        SfiMemZero(&CurPcieHdr, sizeof(CurPcieHdr));
        CurPcieHdr.EndBus = 255U;
      }

      if (Depth < FDT_MAX_DEPTH) {
        Stack[Depth].Kind      = Kind;
        Stack[Depth].AddrCells = ParentAddrCells;
        Stack[Depth].SizeCells = ParentSizeCells;
        Stack[Depth].Disabled  = false;
      }
      Depth++;

    } else if (Tag == FDT_TAG_END_NODE) {
      if (Depth == 0U) {
        return SFI_STATUS_INVALID_FORMAT;
      }
      Depth--;
      if (Depth < FDT_MAX_DEPTH && !Stack[Depth].Disabled) {
        if (Stack[Depth].Kind == NodeKindCpu && CurCpuValid) {
          if (CurCpuNode > MaxSocket) {
            MaxSocket = CurCpuNode;
          }
          CpuHdr.NumCpus++;
          CurCpuValid = false;
        } else if (Stack[Depth].Kind == NodeKindMemory && CurMemCount > 0U) {
          uint32_t MIdx;

          for (MIdx = 0U; MIdx < CurMemCount; MIdx++) {
            Status = XferListAddResource(
              XferList,
              XferResourceSystemMemory,
              CurMemBase[MIdx],
              CurMemSize[MIdx],
              0x07U
              );
            if (!SFI_IS_ERROR(Status)) {
              MemRegions++;
              MemBytes += CurMemSize[MIdx];
            }
            if (CurMemHasNuma) {
              XFERLIST_NUMA_AFFINITY_DESC Numa;

              SfiMemZero(&Numa, sizeof(Numa));
              Numa.DomainType      = XFERLIST_NUMA_DOMAIN_MEMORY;
              Numa.ProximityDomain = CurMemNuma;
              Numa.BaseAddress     = CurMemBase[MIdx];
              Numa.Length          = CurMemSize[MIdx];
              Numa.Flags           = 1U;
              XferListAppend(
                XferList,
                XFERLIST_TAG_NUMA_AFFINITY,
                &Numa,
                (uint32_t)sizeof(Numa)
                );
            }
          }
          CurMemCount = 0U;
        } else if (Stack[Depth].Kind == NodeKindPcie && CurPcieHdr.EcamBase != 0ULL) {
          if (!HasPcie) {
            PcieHdr = CurPcieHdr;
            HasPcie = true;
          }
        }
      } else if (Depth < FDT_MAX_DEPTH) {
        if (Stack[Depth].Kind == NodeKindCpu) {
          CurCpuValid = false;
        } else if (Stack[Depth].Kind == NodeKindMemory) {
          CurMemCount = 0U;
        }
      }

    } else if (Tag == FDT_TAG_PROP) {
      uint32_t      PropLen;
      uint32_t      NameOff;
      const uint8_t *PropData;
      const char    *PropName;
      FDT_NODE_KIND CurKind;
      uint32_t      AddrCells;
      uint32_t      SizeCells;

      if ((size_t)(StructEnd - StructPtr) < 8U) {
        return SFI_STATUS_INVALID_FORMAT;
      }
      PropLen = Swap32(SfiReadU32(StructPtr));
      NameOff = Swap32(SfiReadU32(StructPtr + 4));
      StructPtr += 8;

      if (PropLen > (uint32_t)(StructEnd - StructPtr) || NameOff >= SizeStrings) {
        return SFI_STATUS_INVALID_FORMAT;
      }
      PropData = StructPtr;
      PropName = StringsPtr + NameOff;
      StructPtr += SfiAlignUp32(PropLen, 4U);

      if (Depth == 0U || Depth > FDT_MAX_DEPTH) {
        continue;
      }

      if (SfiStrCmp(PropName, "status") == 0) {
        if (IsStatusDisabled(PropData, PropLen)) {
          Stack[Depth - 1U].Disabled = true;
        }
        continue;
      }

      if (SfiStrCmp(PropName, "#address-cells") == 0 && PropLen == 4U) {
        Stack[Depth - 1U].AddrCells = Swap32(SfiReadU32(PropData));
        continue;
      }
      if (SfiStrCmp(PropName, "#size-cells") == 0 && PropLen == 4U) {
        Stack[Depth - 1U].SizeCells = Swap32(SfiReadU32(PropData));
        continue;
      }

      if (SfiStrCmp(PropName, "device_type") == 0 && PropLen > 0U) {
        if (SfiStrCmp((const char *)PropData, "memory") == 0) {
          if (Stack[Depth - 1U].Kind != NodeKindMemory) {
            Stack[Depth - 1U].Kind = NodeKindMemory;
            CurMemCount            = 0U;
            CurMemHasNuma          = false;
            CurMemNuma             = 0U;
          }
        } else if (SfiStrCmp((const char *)PropData, "cpu") == 0) {
          if (Stack[Depth - 1U].Kind != NodeKindCpu) {
            Stack[Depth - 1U].Kind = NodeKindCpu;
            CurCpuValid            = false;
            CurCpuNode             = 0U;
          }
        } else if (SfiStrCmp((const char *)PropData, "pci") == 0) {
          if (Stack[Depth - 1U].Kind != NodeKindPcie) {
            Stack[Depth - 1U].Kind = NodeKindPcie;
            SfiMemZero(&CurPcieHdr, sizeof(CurPcieHdr));
            CurPcieHdr.EndBus = 255U;
          }
        }
      } else if (SfiStrCmp(PropName, "compatible") == 0 && PropLen > 0U) {
        if (SfiStrStr((const char *)PropData, "arm,gic-v3-its") != NULL) {
          Stack[Depth - 1U].Kind = NodeKindGicIts;
        } else if (SfiStrStr((const char *)PropData, "arm,gic-v3") != NULL) {
          Stack[Depth - 1U].Kind = NodeKindGic;
        } else if (SfiStrStr((const char *)PropData, "pci-host-ecam-generic") != NULL) {
          if (Stack[Depth - 1U].Kind != NodeKindPcie) {
            Stack[Depth - 1U].Kind = NodeKindPcie;
            SfiMemZero(&CurPcieHdr, sizeof(CurPcieHdr));
            CurPcieHdr.EndBus = 255U;
          }
        }
      }

      CurKind   = Stack[Depth - 1U].Kind;
      AddrCells = (Depth >= 2U) ? Stack[Depth - 2U].AddrCells : 2U;
      SizeCells = (Depth >= 2U) ? Stack[Depth - 2U].SizeCells : 2U;

      if (CurKind == NodeKindRoot) {
        if (SfiStrCmp(PropName, "machine-version-major") == 0 && PropLen == 4U) {
          PlatMajor = Swap32(SfiReadU32(PropData));
        } else if (SfiStrCmp(PropName, "machine-version-minor") == 0 && PropLen == 4U) {
          PlatMinor = Swap32(SfiReadU32(PropData));
        }
      } else if (CurKind == NodeKindMemory) {
        if (SfiStrCmp(PropName, "reg") == 0) {
          uint32_t Stride;
          uint32_t Off;

          Stride = (AddrCells + SizeCells) * 4U;
          if (Stride > 0U) {
            for (Off = 0U; Off + Stride <= PropLen && CurMemCount < FDT_MAX_MEM_TUPLES; Off += Stride) {
              uint64_t RBase;
              uint64_t RSize;

              RBase = ReadCells(PropData + Off, AddrCells);
              RSize = ReadCells(PropData + Off + AddrCells * 4U, SizeCells);
              if (RSize > 0ULL) {
                CurMemBase[CurMemCount] = RBase;
                CurMemSize[CurMemCount] = RSize;
                CurMemCount++;
              }
            }
          }
        } else if (SfiStrCmp(PropName, "numa-node-id") == 0 && PropLen == 4U) {
          CurMemHasNuma = true;
          CurMemNuma    = Swap32(SfiReadU32(PropData));
        }
      } else if (CurKind == NodeKindCpu) {
        if (SfiStrCmp(PropName, "reg") == 0 && PropLen >= 4U) {
          CurCpuValid = true;
        } else if (SfiStrCmp(PropName, "numa-node-id") == 0 && PropLen == 4U) {
          CurCpuNode = Swap32(SfiReadU32(PropData));
        }
      } else if (CurKind == NodeKindGic) {
        if (SfiStrCmp(PropName, "reg") == 0 && PropLen >= 32U) {
          HasGic = true;
          IntcDesc.ControllerType = XFERLIST_INTC_TYPE_GICV3;
          IntcDesc.BaseAddr0      = Swap64(SfiReadU64(PropData));
          IntcDesc.BaseAddr1      = Swap64(SfiReadU64(PropData + 16));
        }
      } else if (CurKind == NodeKindGicIts) {
        if (SfiStrCmp(PropName, "reg") == 0 && PropLen >= 8U) {
          HasGic = true;
          IntcDesc.ControllerType = XFERLIST_INTC_TYPE_GICV3;
          if (IntcDesc.BaseAddr2 == 0ULL) {
            IntcDesc.BaseAddr2 = Swap64(SfiReadU64(PropData));
          }
        }
      } else if (CurKind == NodeKindPcie) {
        if (SfiStrCmp(PropName, "reg") == 0 && PropLen >= 16U) {
          CurPcieHdr.EcamBase = Swap64(SfiReadU64(PropData));
          CurPcieHdr.EcamSize = Swap64(SfiReadU64(PropData + 8));
        } else if (SfiStrCmp(PropName, "bus-range") == 0 && PropLen >= 8U) {
          CurPcieHdr.StartBus = (uint8_t)Swap32(SfiReadU32(PropData));
          CurPcieHdr.EndBus   = (uint8_t)Swap32(SfiReadU32(PropData + 4));
        } else if (SfiStrCmp(PropName, "linux,pci-domain") == 0 && PropLen >= 4U) {
          CurPcieHdr.Segment = (uint16_t)Swap32(SfiReadU32(PropData));
        } else if (SfiStrCmp(PropName, "ranges") == 0 && PropLen >= 28U) {
          uint32_t ROff;

          for (ROff = 0U; ROff + 28U <= PropLen; ROff += 28U) {
            uint32_t RFlags;
            uint64_t CpuAddr;
            uint64_t RLen;

            RFlags  = Swap32(SfiReadU32(PropData + ROff));
            CpuAddr = Swap64(SfiReadU64(PropData + ROff + 12));
            RLen    = Swap64(SfiReadU64(PropData + ROff + 20));
            if ((RFlags & 0x03000000U) == 0x02000000U) {
              CurPcieHdr.Mmio32Base = CpuAddr;
              CurPcieHdr.Mmio32Size = RLen;
            } else if ((RFlags & 0x03000000U) == 0x03000000U) {
              CurPcieHdr.Mmio64Base = CpuAddr;
              CurPcieHdr.Mmio64Size = RLen;
            }
          }
        }
      }

    } else if (Tag == FDT_TAG_NOP) {
      continue;
    } else if (Tag == FDT_TAG_END) {
      break;
    } else {
      return SFI_STATUS_INVALID_FORMAT;
    }
  }

  /* 3. Pass 2: stream CPU topology directly into Transfer List (zero stack array) */
  if (CpuHdr.NumCpus > 0U) {
    uint32_t PayloadSize;
    void     *PayloadPtr;

    if (CpuHdr.NumCpus > (0xFFFFFFFFU - (uint32_t)sizeof(CpuHdr)) / (uint32_t)sizeof(XFERLIST_CPU_CORE_ENTRY)) {
      return SFI_STATUS_BUFFER_TOO_SMALL;
    }
    CpuHdr.Arch            = XFERLIST_CPU_ARCH_ARM64;
    CpuHdr.Sockets         = MaxSocket + 1U;
    CpuHdr.Clusters        = CpuHdr.Sockets;
    CpuHdr.CoresPerCluster = CpuHdr.NumCpus / CpuHdr.Sockets;
    CpuHdr.ThreadsPerCore  = 1U;

    PayloadSize = (uint32_t)sizeof(CpuHdr) +
                  CpuHdr.NumCpus * (uint32_t)sizeof(XFERLIST_CPU_CORE_ENTRY);
    PayloadPtr  = NULL;
    Status      = XferListReserveEntry(
      XferList,
      XFERLIST_TAG_CPU_TOPOLOGY,
      PayloadSize,
      &PayloadPtr
      );
    if (SFI_IS_ERROR(Status)) {
      return Status;
    }
    SfiMemCopy(PayloadPtr, &CpuHdr, sizeof(CpuHdr));
    Status = PopulateCpuEntriesFromFdt(
      StructStart,
      StructEnd,
      StringsPtr,
      SizeStrings,
      (uint8_t *)PayloadPtr + sizeof(CpuHdr),
      CpuHdr.NumCpus
      );
    if (SFI_IS_ERROR(Status)) {
      return Status;
    }
    XferListUpdateChecksum(XferList);
  }

  if (HasGic && IntcDesc.BaseAddr0 != 0ULL) {
    IntcDesc.VersionMajor = PlatMajor;
    IntcDesc.VersionMinor = PlatMinor;
    Status = XferListAppend(
      XferList,
      XFERLIST_TAG_INTERRUPT_CTRL,
      &IntcDesc,
      (uint32_t)sizeof(IntcDesc)
      );
    if (SFI_IS_ERROR(Status)) {
      return Status;
    }
  }

  if (HasPcie && PcieHdr.EcamBase != 0ULL) {
    Status = XferListAppend(
      XferList,
      XFERLIST_TAG_PCIE_TOPOLOGY,
      &PcieHdr,
      (uint32_t)sizeof(PcieHdr)
      );
    if (SFI_IS_ERROR(Status)) {
      return Status;
    }
  }

  if (SummaryOut != NULL) {
    SummaryOut->MemoryRegionCount    = MemRegions;
    SummaryOut->TotalMemoryBytes     = MemBytes;
    SummaryOut->CpuCount             = CpuHdr.NumCpus;
    SummaryOut->SocketCount          = CpuHdr.Sockets;
    SummaryOut->GicDistributorBase   = IntcDesc.BaseAddr0;
    SummaryOut->GicRedistributorBase = IntcDesc.BaseAddr1;
    SummaryOut->GicItsBase           = IntcDesc.BaseAddr2;
    SummaryOut->PcieEcamBase         = PcieHdr.EcamBase;
    SummaryOut->PcieEcamSize         = PcieHdr.EcamSize;
    SummaryOut->PlatformVerMajor     = PlatMajor;
    SummaryOut->PlatformVerMinor     = PlatMinor;
  }

  return SFI_SUCCESS;
}
