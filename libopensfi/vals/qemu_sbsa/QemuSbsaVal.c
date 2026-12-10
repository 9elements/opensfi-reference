/** @file
 *  openSFI FAS v0.5 Freestanding VAL for QEMU ARM64 SBSA Reference Platform.
 *
 *  Implements the Co-Processor / Pre-AP execution profile: runs in TF-A BL2
 *  (or standalone freestanding) to ingest UPCI policy + hardware DTB facts and
 *  stage normative Firmware Handoff v2 (0x4A0FB10B) openSFI Transfer Entries
 *  in range 0x1000-0x1FFF for zero-SMC EDK2/host discovery.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include "QemuSbsaVal.h"
#include <opensfi/OpenSfiDemoPubKey.h>
#include <opensfi/OpenSfiFdtAdapter.h>
#include <opensfi/OpenSfiSmbiosAcpi.h>
#include "../../src/common/SfiMem.h"

#define SBSA_DEFAULT_ECAM_BASE    0xF0000000ULL
#define SBSA_DEFAULT_ECAM_SIZE    0x10000000ULL
#define SBSA_DEFAULT_MMIO32_BASE  0x80000000ULL
#define SBSA_DEFAULT_MMIO32_SIZE  0x70000000ULL
#define SBSA_DEFAULT_MMIO64_BASE  0x100000000ULL
#define SBSA_DEFAULT_MMIO64_SIZE  0xFF00000000ULL
#define SBSA_DEFAULT_RAM_BASE     0x10000000000ULL
#define SBSA_DEFAULT_RAM_SIZE     0x80000000ULL
#define SBSA_DEFAULT_GICD_BASE    0x40060000ULL
#define SBSA_DEFAULT_GICR_BASE    0x40080000ULL
#define SBSA_DEFAULT_GITS_BASE    0x44081000ULL

#define SBSA_MAX_PORTS            16U

static const QEMU_SBSA_HW_FACTS *gHwFacts = NULL;
static const uint8_t            *gStaticUpciBlob = NULL;
static size_t                   gStaticUpciBlobSize = 0U;

#ifdef OPENSFI_HOST_TEST
static QEMU_SBSA_MIDR_HOOK gTestMidrHook = NULL;

void
QemuSbsaValSetTestMidrHook (
  QEMU_SBSA_MIDR_HOOK Hook
  )
{
  gTestMidrHook = Hook;
}
#endif

void
QemuSbsaValSetContext (
  const QEMU_SBSA_HW_FACTS *HwFacts,
  const uint8_t            *StaticUpciBlob,
  size_t                   StaticUpciBlobSize
  )
{
  gHwFacts            = HwFacts;
  gStaticUpciBlob     = StaticUpciBlob;
  gStaticUpciBlobSize = StaticUpciBlobSize;
}

static bool
CheckArmSbsaSoc (
  void
  )
{
  uint64_t Midr;
  uint32_t Implementer;

#ifdef OPENSFI_HOST_TEST
  if (gTestMidrHook != NULL) {
    Midr = gTestMidrHook();
  } else {
    Midr = 0ULL;
  }
#elif defined(__aarch64__) || defined(_M_ARM64)
  __asm__ volatile ("mrs %0, midr_el1" : "=r" (Midr));
#else
  Midr = 0ULL;
#endif

  /* Accept Arm Ltd (0x41) implementer (Cortex-A57, Neoverse N1/N2/V1/V2). */
  Implementer = (uint32_t)((Midr >> 24) & 0xFFU);
  return (Implementer == 0x41U);
}

static SFIStatus
ValidateEnvelopes (
  const SFI_INPUT_ENVELOPE *In,
  const SFI_OUTPUT_ENVELOPE *Out
  )
{
  if (In == NULL || Out == NULL) {
    return SFI_STATUS_INVALID_PARAMETER;
  }
  if (In->StructVersion != SFI_ENVELOPE_VERSION_1 ||
      In->TotalSize < sizeof(SFI_INPUT_ENVELOPE)) {
    return SFI_STATUS_INVALID_FORMAT;
  }
  if (In->OutputCapacity < sizeof(SFI_OUTPUT_ENVELOPE)) {
    return SFI_STATUS_OUT_OF_MEMORY;
  }
  return SFI_SUCCESS;
}

static SFIStatus
ResolveActivePolicy (
  const SFI_INPUT_ENVELOPE      *In,
  const uint8_t                 **ActiveBlobOut,
  size_t                        *ActiveBlobSizeOut,
  XFERLIST_UPCI_PROVENANCE_DESC *ProvOut,
  uint32_t                      *OutFlags
  )
{
  const void              *PayloadPtr;
  SFIStatus               WireStatus;
  UPCI_WIRE_HEADER        Hdr;
  const void              *MetaPtr;
  uint32_t                MetaSize;
  UPCI_WIRE_PLATFORM_META Meta;

  SfiMemZero(ProvOut, sizeof(*ProvOut));
  *ActiveBlobOut     = NULL;
  *ActiveBlobSizeOut = 0U;

  if (In->PayloadAddr != 0ULL &&
      In->PayloadSize > 0U &&
      (In->PayloadFormat == SFI_PAYLOAD_FORMAT_UPCI_WIRE ||
       In->PayloadFormat == SFI_PAYLOAD_FORMAT_UPCI_HYBRID)) {
    UPCI_VERIFY_POLICY        VerifyPolicy;
    const UPCI_ROLLBACK_STORE *RollbackStore;
    const uint8_t             *InnerBlob;
    size_t                    InnerSize;
    bool                      Authenticated;
    uint32_t                  RollbackVer;
    uint32_t                  RejectReason;
    uint32_t                  VerifiedKeyId;
    uint32_t                  EffectiveFloor;
    bool                      NvStoreActive;

    RollbackStore = (const UPCI_ROLLBACK_STORE *)(uintptr_t)In->RollbackStoreAddr;
    SfiMemZero(&VerifyPolicy, sizeof(VerifyPolicy));
    VerifyPolicy.Ed25519PubKey      = gOpenSfiDemoEd25519PubKey;
    VerifyPolicy.Keyring            = gOpenSfiDemoKeyring;
    VerifyPolicy.KeyringCount       = OPENSFI_DEMO_KEYRING_COUNT;
    VerifyPolicy.MinRollbackVersion = 1U;
    VerifyPolicy.RequireSignature   = ((In->Flags & SFI_INPUT_FLAG_REQUIRE_SIGNED) != 0U);
    VerifyPolicy.RejectReasonOut    = &RejectReason;
    VerifyPolicy.VerifiedKeyIDOut   = &VerifiedKeyId;
    VerifyPolicy.RollbackStore      = RollbackStore;
    VerifyPolicy.EffectiveFloorOut  = &EffectiveFloor;
    VerifyPolicy.NvStoreActiveOut   = &NvStoreActive;

    PayloadPtr     = (const void *)(uintptr_t)In->PayloadAddr;
    InnerBlob      = NULL;
    InnerSize      = 0U;
    Authenticated  = false;
    RollbackVer    = 0xFFFFFFFFU;
    RejectReason   = UPCI_REJECT_NONE;
    VerifiedKeyId  = 0U;
    EffectiveFloor = 1U;
    NvStoreActive  = false;
    WireStatus     = UpciWireUnwrapAndValidate(
      PayloadPtr,
      (size_t)In->PayloadSize,
      &VerifyPolicy,
      &InnerBlob,
      &InnerSize,
      &Authenticated,
      &RollbackVer
      );
    if (NvStoreActive) {
      ProvOut->Flags |= XFERLIST_UPCI_FLAG_NV_ROLLBACK_ACTIVE;
      ProvOut->Flags |= ((EffectiveFloor & 0xFFU) << XFERLIST_UPCI_RB_FLOOR_SHIFT);
    }
    if (WireStatus == SFI_SUCCESS) {
      *ActiveBlobOut        = InnerBlob;
      *ActiveBlobSizeOut    = InnerSize;
      *OutFlags            |= SFI_OUTPUT_FLAG_DYNAMIC_POLICY;
      ProvOut->PolicySource = XFERLIST_UPCI_SOURCE_DYNAMIC_WIRE;
      if (Authenticated) {
        ProvOut->Flags |= XFERLIST_UPCI_FLAG_AUTHENTICATED;
        ProvOut->Flags |= ((VerifiedKeyId & 0xFFU) << XFERLIST_UPCI_KEY_ID_SHIFT);
      }
    } else {
      if ((In->Flags & SFI_INPUT_FLAG_STRICT_POLICY) != 0U) {
        return SFI_STATUS_SECURITY_VIOLATION;
      }
      *OutFlags |= SFI_OUTPUT_FLAG_DEGRADED_FALLBACK;
      if (RejectReason == UPCI_REJECT_ROLLBACK) {
        ProvOut->Flags |= XFERLIST_UPCI_FLAG_ROLLBACK_REJECT;
      } else if (RejectReason == UPCI_REJECT_REVOKED_KEY) {
        ProvOut->Flags |= XFERLIST_UPCI_FLAG_REVOKED_KEY_REJECT;
      } else if (RejectReason == UPCI_REJECT_UNKNOWN_KEY) {
        ProvOut->Flags |= XFERLIST_UPCI_FLAG_UNKNOWN_KEY_REJECT;
      } else if (RejectReason == UPCI_REJECT_UNSIGNED) {
        ProvOut->Flags |= XFERLIST_UPCI_FLAG_UNSIGNED_REJECT;
      } else if (RejectReason == UPCI_REJECT_BAD_SIGNATURE) {
        ProvOut->Flags |= XFERLIST_UPCI_FLAG_BAD_SIG_REJECT;
      }
      if (gStaticUpciBlob != NULL &&
          UpciWireValidate(gStaticUpciBlob, gStaticUpciBlobSize) == SFI_SUCCESS) {
        *ActiveBlobOut        = gStaticUpciBlob;
        *ActiveBlobSizeOut    = gStaticUpciBlobSize;
        ProvOut->PolicySource = XFERLIST_UPCI_SOURCE_DEGRADED_FALLBACK;
      } else {
        ProvOut->PolicySource = XFERLIST_UPCI_SOURCE_DEGRADED_FALLBACK;
        SfiStrnCopy(ProvOut->BoardName, "qemu-sbsa-builtin-safe", sizeof(ProvOut->BoardName));
        return SFI_SUCCESS;
      }
    }
  } else if (gStaticUpciBlob != NULL &&
             UpciWireValidate(gStaticUpciBlob, gStaticUpciBlobSize) == SFI_SUCCESS) {
    *ActiveBlobOut        = gStaticUpciBlob;
    *ActiveBlobSizeOut    = gStaticUpciBlobSize;
    *OutFlags            |= SFI_OUTPUT_FLAG_STATIC_FALLBACK;
    ProvOut->PolicySource = XFERLIST_UPCI_SOURCE_STATIC_FALLBACK;
  } else {
    *OutFlags            |= SFI_OUTPUT_FLAG_STATIC_FALLBACK;
    ProvOut->PolicySource = XFERLIST_UPCI_SOURCE_NONE;
    SfiStrnCopy(ProvOut->BoardName, "qemu-sbsa-default", sizeof(ProvOut->BoardName));
    return SFI_SUCCESS;
  }

  SfiMemCopy(&Hdr, *ActiveBlobOut, sizeof(Hdr));
  ProvOut->SchemaVersion = Hdr.Version;
  ProvOut->WireCrc32     = Hdr.Crc32;
  ProvOut->WireLength    = Hdr.TotalLength;
  ProvOut->TagCount      = Hdr.TagCount;
  ProvOut->Flags        |= Hdr.Flags;
  if ((Hdr.Flags & UPCI_WIRE_FLAG_HAS_VENDOR_EXT) != 0U) {
    ProvOut->Flags |= XFERLIST_UPCI_FLAG_TIER1_HYBRID;
  }

  MetaPtr  = NULL;
  MetaSize = 0U;
  if (UpciWireFindFirst(*ActiveBlobOut, *ActiveBlobSizeOut, UPCI_WIRE_TAG_PLATFORM_META, &MetaPtr, &MetaSize) == SFI_SUCCESS &&
      MetaSize >= sizeof(UPCI_WIRE_PLATFORM_META)) {
    SfiMemCopy(&Meta, MetaPtr, sizeof(Meta));
    SfiStrnCopy(ProvOut->BoardName, Meta.BoardName, sizeof(ProvOut->BoardName));
  } else {
    SfiStrnCopy(ProvOut->BoardName, "qemu-sbsa-upci", sizeof(ProvOut->BoardName));
  }
  return SFI_SUCCESS;
}

static SFIStatus
StageMemInit (
  const SFI_INPUT_ENVELOPE *In,
  SFI_OUTPUT_ENVELOPE      *Out
  )
{
  XFERLIST_HEADER               *Tl;
  const uint8_t                 *ActiveBlob;
  size_t                        ActiveBlobSize;
  XFERLIST_UPCI_PROVENANCE_DESC Prov;
  SFIStatus                     Status;
  uint64_t                      RamBase;
  uint64_t                      RamSize;
  uint32_t                      NumCpus;
  uint32_t                      Idx;
  XFERLIST_CPU_TOPOLOGY_HEADER  CpuHdr;
  void                          *CpuPayload;
  XFERLIST_INTERRUPT_CTRL_DESC  Intc;
  XFERLIST_NUMA_AFFINITY_DESC   Numa;

  if (Out->TransferListAddr == 0ULL || Out->TransferListSize < sizeof(XFERLIST_HEADER)) {
    return SFI_STATUS_BUFFER_TOO_SMALL;
  }
  Tl = (XFERLIST_HEADER *)(uintptr_t)Out->TransferListAddr;
  Status = XferListValidate(Tl, Out->TransferListSize);
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  Status = ResolveActivePolicy(In, &ActiveBlob, &ActiveBlobSize, &Prov, &Out->Flags);
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  /* If caller supplied a raw FDT in Payload, synthesize directly from FDT. */
  if (In->PayloadFormat == SFI_PAYLOAD_FORMAT_FDT &&
      In->PayloadAddr != 0ULL && In->PayloadSize > 0U) {
    OPENSFI_FDT_SUMMARY FdtSum;

    Status = OpenSfiSynthesizeFromFdt(
      (const void *)(uintptr_t)In->PayloadAddr,
      In->PayloadSize,
      Tl,
      &FdtSum
      );
    if (SFI_IS_ERROR(Status)) {
      return Status;
    }
    RamSize = (FdtSum.TotalMemoryBytes > 0ULL) ? FdtSum.TotalMemoryBytes : SBSA_DEFAULT_RAM_SIZE;
    Status = OpenSfiAppendSmbiosType17(
      Tl,
      0x1700U,
      RamSize,
      4800U,
      "DIMM_A0",
      "NODE_0",
      "OCP-openSFI",
      Prov.BoardName
      );
    if (SFI_IS_ERROR(Status)) {
      return Status;
    }
    Status = XferListAddBootMode(Tl, 0U);
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  Status = XferListAddLog(Tl, 0U, "qemu-sbsa-val: OSIP.MIP complete (zero-SMC)");
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  Status = XferListAppend(Tl, XFERLIST_TAG_UPCI_PROVENANCE, &Prov, (uint32_t)sizeof(Prov));
    if (SFI_IS_ERROR(Status)) {
      return Status;
    }
    Out->Flags |= SFI_OUTPUT_FLAG_ZERO_SMC_ACTIVE;
    return SFI_SUCCESS;
  }

  RamBase = (gHwFacts != NULL && gHwFacts->RamSize > 0ULL) ? gHwFacts->RamBase : SBSA_DEFAULT_RAM_BASE;
  RamSize = (gHwFacts != NULL && gHwFacts->RamSize > 0ULL) ? gHwFacts->RamSize : SBSA_DEFAULT_RAM_SIZE;

  Status = XferListAddResource(Tl, XferResourceSystemMemory, RamBase, RamSize, 0x07U);
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  SfiMemZero(&Numa, sizeof(Numa));
  Numa.DomainType      = XFERLIST_NUMA_DOMAIN_MEMORY;
  Numa.ProximityDomain = (gHwFacts != NULL) ? gHwFacts->RamNodeID : 0U;
  Numa.BaseAddress     = RamBase;
  Numa.Length          = RamSize;
  Numa.Flags           = 1U;
  Status = XferListAppend(Tl, XFERLIST_TAG_NUMA_AFFINITY, &Numa, (uint32_t)sizeof(Numa));
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  SfiMemZero(&CpuHdr, sizeof(CpuHdr));
  NumCpus = (gHwFacts != NULL && gHwFacts->NumCpus > 0U) ? gHwFacts->NumCpus : 4U;
  if (gHwFacts != NULL && NumCpus > 64U) {
    NumCpus = 64U; /* QEMU_SBSA_HW_FACTS inline array holds 64 entries; use FDT for >64 */
  }
  CpuHdr.Arch            = XFERLIST_CPU_ARCH_ARM64;
  CpuHdr.NumCpus         = NumCpus;
  CpuHdr.Sockets         = (gHwFacts != NULL && gHwFacts->Sockets > 0U) ? gHwFacts->Sockets : 1U;
  CpuHdr.Clusters        = (gHwFacts != NULL && gHwFacts->Clusters > 0U) ? gHwFacts->Clusters : 1U;
  CpuHdr.CoresPerCluster = (gHwFacts != NULL && gHwFacts->Cores > 0U) ? gHwFacts->Cores : NumCpus;
  CpuHdr.ThreadsPerCore  = (gHwFacts != NULL && gHwFacts->Threads > 0U) ? gHwFacts->Threads : 1U;

  CpuPayload = NULL;
  Status = XferListReserveEntry(
    Tl,
    XFERLIST_TAG_CPU_TOPOLOGY,
    (uint32_t)sizeof(CpuHdr) + NumCpus * (uint32_t)sizeof(XFERLIST_CPU_CORE_ENTRY),
    &CpuPayload
    );
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }
  SfiMemCopy(CpuPayload, &CpuHdr, sizeof(CpuHdr));
  for (Idx = 0U; Idx < NumCpus; Idx++) {
    XFERLIST_CPU_CORE_ENTRY Entry;

    SfiMemZero(&Entry, sizeof(Entry));
    Entry.HardwareID = (gHwFacts != NULL) ? gHwFacts->CpuMpidr[Idx] : (uint64_t)Idx;
    Entry.NumaNodeID = (gHwFacts != NULL) ? gHwFacts->CpuNodeID[Idx] : 0U;
    Entry.Flags      = (Idx == 0U) ? 0x03U : 0x01U;
    SfiMemCopy(
      (uint8_t *)CpuPayload + sizeof(CpuHdr) + Idx * sizeof(Entry),
      &Entry,
      sizeof(Entry)
      );
  }
  XferListUpdateChecksum(Tl);

  SfiMemZero(&Intc, sizeof(Intc));
  Intc.ControllerType = XFERLIST_INTC_TYPE_GICV3;
  Intc.VersionMajor   = (gHwFacts != NULL) ? gHwFacts->PlatformVerMajor : 0U;
  Intc.VersionMinor   = (gHwFacts != NULL) ? gHwFacts->PlatformVerMinor : 4U;
  Intc.BaseAddr0      = (gHwFacts != NULL && gHwFacts->GicDistBase != 0ULL) ? gHwFacts->GicDistBase : SBSA_DEFAULT_GICD_BASE;
  Intc.BaseAddr1      = (gHwFacts != NULL && gHwFacts->GicRedistBase != 0ULL) ? gHwFacts->GicRedistBase : SBSA_DEFAULT_GICR_BASE;
  Intc.BaseAddr2      = (gHwFacts != NULL && gHwFacts->GicItsBase != 0ULL) ? gHwFacts->GicItsBase : SBSA_DEFAULT_GITS_BASE;
  Status = XferListAppend(Tl, XFERLIST_TAG_INTERRUPT_CTRL, &Intc, (uint32_t)sizeof(Intc));
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  {
    uint16_t   MemSpeedMtps;
    const void *MemPolPtr;
    uint32_t   MemPolSize;

    MemSpeedMtps = 4800U;
    MemPolPtr    = NULL;
    MemPolSize   = 0U;
    if (ActiveBlob != NULL &&
        UpciWireFindFirst(ActiveBlob, ActiveBlobSize, UPCI_WIRE_TAG_MEMORY_POLICY, &MemPolPtr, &MemPolSize) == SFI_SUCCESS &&
        MemPolSize >= sizeof(UPCI_WIRE_MEMORY_POLICY)) {
      UPCI_WIRE_MEMORY_POLICY MemPol;

      SfiMemCopy(&MemPol, MemPolPtr, sizeof(MemPol));
      if (MemPol.MaxSpeedMtps > 0U) {
        MemSpeedMtps = MemPol.MaxSpeedMtps;
      }
    }

    Status = OpenSfiAppendSmbiosType17(
      Tl,
      0x1700U,
      RamSize,
      MemSpeedMtps,
      "DIMM_A0",
      "NODE_0",
      "OCP-openSFI",
      Prov.BoardName
      );
    if (SFI_IS_ERROR(Status)) {
      return Status;
    }
  }

  Status = XferListAddBootMode(Tl, 0U);
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  Status = XferListAddLog(Tl, 0U, "qemu-sbsa-val: OSIP.MIP complete (zero-SMC)");
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  Status = XferListAppend(Tl, XFERLIST_TAG_UPCI_PROVENANCE, &Prov, (uint32_t)sizeof(Prov));
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  Out->Flags |= SFI_OUTPUT_FLAG_ZERO_SMC_ACTIVE;
  return SFI_SUCCESS;
}

static SFIStatus
StageSiReconfig (
  const SFI_INPUT_ENVELOPE *In,
  SFI_OUTPUT_ENVELOPE      *Out
  )
{
  XFERLIST_HEADER               *Tl;
  const uint8_t                 *ActiveBlob;
  size_t                        ActiveBlobSize;
  XFERLIST_UPCI_PROVENANCE_DESC Prov;
  XFERLIST_PCIE_TOPOLOGY_HEADER PcieHdr;
  XFERLIST_PCIE_ROOT_PORT_DESC  Ports[SBSA_MAX_PORTS];
  UPCI_WIRE_ITERATOR            Iter;
  uint16_t                      TagID;
  const void                    *Payload;
  uint32_t                      PayloadSize;
  SFIStatus                     Status;
  uint32_t                      PortCount;

  if (Out->TransferListAddr == 0ULL || Out->TransferListSize < sizeof(XFERLIST_HEADER)) {
    return SFI_STATUS_BUFFER_TOO_SMALL;
  }
  Tl = (XFERLIST_HEADER *)(uintptr_t)Out->TransferListAddr;
  Status = XferListValidate(Tl, Out->TransferListSize);
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  Status = ResolveActivePolicy(In, &ActiveBlob, &ActiveBlobSize, &Prov, &Out->Flags);
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  SfiMemZero(&PcieHdr, sizeof(PcieHdr));
  SfiMemZero(Ports, sizeof(Ports));

  PcieHdr.Segment    = 0U;
  PcieHdr.StartBus   = 0U;
  PcieHdr.EndBus     = 255U;
  PcieHdr.EcamBase   = (gHwFacts != NULL && gHwFacts->PcieEcamBase != 0ULL) ? gHwFacts->PcieEcamBase : SBSA_DEFAULT_ECAM_BASE;
  PcieHdr.EcamSize   = (gHwFacts != NULL && gHwFacts->PcieEcamSize != 0ULL) ? gHwFacts->PcieEcamSize : SBSA_DEFAULT_ECAM_SIZE;
  PcieHdr.Mmio32Base = (gHwFacts != NULL && gHwFacts->PcieMmio32Base != 0ULL) ? gHwFacts->PcieMmio32Base : SBSA_DEFAULT_MMIO32_BASE;
  PcieHdr.Mmio32Size = (gHwFacts != NULL && gHwFacts->PcieMmio32Size != 0ULL) ? gHwFacts->PcieMmio32Size : SBSA_DEFAULT_MMIO32_SIZE;
  PcieHdr.Mmio64Base = (gHwFacts != NULL && gHwFacts->PcieMmio64Base != 0ULL) ? gHwFacts->PcieMmio64Base : SBSA_DEFAULT_MMIO64_BASE;
  PcieHdr.Mmio64Size = (gHwFacts != NULL && gHwFacts->PcieMmio64Size != 0ULL) ? gHwFacts->PcieMmio64Size : SBSA_DEFAULT_MMIO64_SIZE;

  PortCount = 0U;
  if (ActiveBlob != NULL && UpciWireIterInit(ActiveBlob, ActiveBlobSize, &Iter) == SFI_SUCCESS) {
    while (UpciWireIterNext(&Iter, &TagID, &Payload, &PayloadSize)) {
      if (TagID == UPCI_WIRE_TAG_PCIE_PORT &&
          PayloadSize >= sizeof(UPCI_WIRE_PCIE_PORT) &&
          PortCount < SBSA_MAX_PORTS) {
        UPCI_WIRE_PCIE_PORT WirePort;

        SfiMemCopy(&WirePort, Payload, sizeof(WirePort));
        Ports[PortCount].PortIndex          = (uint16_t)PortCount;
        Ports[PortCount].SocketID           = WirePort.SocketID;
        Ports[PortCount].Segment            = 0U;
        Ports[PortCount].Bus                = 0U;
        Ports[PortCount].Device             = (uint8_t)(PortCount + 4U);
        Ports[PortCount].Function           = 0U;
        Ports[PortCount].MaxSpeedGen        = WirePort.MaxGen;
        Ports[PortCount].MaxLinkWidth       = WirePort.LaneWidth;
        Ports[PortCount].CurrentSpeedGen    = WirePort.MaxGen;
        Ports[PortCount].CurrentLinkWidth   = WirePort.LaneWidth;
        Ports[PortCount].SlotPowerLimitMw   = WirePort.SlotPowerLimitMw;
        Ports[PortCount].PhysicalSlotNumber = WirePort.PhysicalSlotNumber;
        Ports[PortCount].Flags              = XFERLIST_PCIE_PORT_FLAG_SLOT_IMPL;
        if ((WirePort.Flags & UPCI_PORT_FLAG_ENABLED) != 0U) {
          Ports[PortCount].Flags |= XFERLIST_PCIE_PORT_FLAG_ENABLED;
        }
        if ((WirePort.Flags & UPCI_PORT_FLAG_CXL_SUPPORTED) != 0U) {
          Ports[PortCount].Flags |= XFERLIST_PCIE_PORT_FLAG_CXL;
        }
        if ((WirePort.Flags & (UPCI_PORT_FLAG_HOTPLUG_BASIC | UPCI_PORT_FLAG_HOTPLUG_MANAGED)) != 0U) {
          Ports[PortCount].Flags |= XFERLIST_PCIE_PORT_FLAG_HOTPLUG;
        }
        SfiStrnCopy(Ports[PortCount].SlotDesignation, WirePort.PortName, sizeof(Ports[PortCount].SlotDesignation));
        PortCount++;
      }
    }
  }

  /* Fallback minimal root port if no UPCI port tags supplied */
  if (PortCount == 0U) {
    Ports[0].PortIndex          = 0U;
    Ports[0].Device             = 1U;
    Ports[0].MaxSpeedGen        = 4U;
    Ports[0].MaxLinkWidth       = 16U;
    Ports[0].CurrentSpeedGen    = 4U;
    Ports[0].CurrentLinkWidth   = 16U;
    Ports[0].Flags              = XFERLIST_PCIE_PORT_FLAG_ENABLED | XFERLIST_PCIE_PORT_FLAG_SLOT_IMPL;
    Ports[0].SlotPowerLimitMw   = 75000U;
    Ports[0].PhysicalSlotNumber = 1U;
    SfiStrnCopy(Ports[0].SlotDesignation, "SBSA_SLOT_0", sizeof(Ports[0].SlotDesignation));
    PortCount = 1U;
  }

  PcieHdr.PortCount = PortCount;
  Status = XferListAppendSplit(
    Tl,
    XFERLIST_TAG_PCIE_TOPOLOGY,
    &PcieHdr,
    (uint32_t)sizeof(PcieHdr),
    Ports,
    PortCount * (uint32_t)sizeof(XFERLIST_PCIE_ROOT_PORT_DESC)
    );
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  /* Forward Tier 0 Board Peripherals (0x000A->0x100B), GPIOs (0x0004->0x100C),
   * and Tier 1 vendor_extensions (0x2000-0x2FFF) into Transfer List. */
  if (ActiveBlob != NULL &&
      UpciWireIterInit(ActiveBlob, ActiveBlobSize, &Iter) == SFI_SUCCESS) {
    while (UpciWireIterNext(&Iter, &TagID, &Payload, &PayloadSize)) {
      if (TagID == UPCI_WIRE_TAG_BOARD_PERIPHERAL &&
          PayloadSize >= sizeof(XFERLIST_BOARD_PERIPHERAL_DESC)) {
        Status = XferListAppend(
          Tl,
          XFERLIST_TAG_BOARD_PERIPHERAL,
          Payload,
          (uint32_t)sizeof(XFERLIST_BOARD_PERIPHERAL_DESC)
          );
        if (SFI_IS_ERROR(Status)) {
          return Status;
        }
      } else if (TagID == UPCI_WIRE_TAG_GPIO_PIN &&
                 PayloadSize >= sizeof(XFERLIST_GPIO_PIN_DESC)) {
        Status = XferListAppend(
          Tl,
          XFERLIST_TAG_GPIO_MAP,
          Payload,
          (uint32_t)sizeof(XFERLIST_GPIO_PIN_DESC)
          );
        if (SFI_IS_ERROR(Status)) {
          return Status;
        }
      } else if (TagID >= UPCI_WIRE_TAG_VENDOR_EXT_MIN &&
                 TagID <= UPCI_WIRE_TAG_VENDOR_EXT_MAX &&
                 PayloadSize >= sizeof(UPCI_WIRE_VENDOR_EXT_HEADER)) {
        uint32_t VendorTlTag;

        VendorTlTag = XFERLIST_TAG_VENDOR_MIN +
                      (uint32_t)(TagID - UPCI_WIRE_TAG_VENDOR_EXT_MIN);
        Status = XferListAppend(Tl, VendorTlTag, Payload, PayloadSize);
        if (SFI_IS_ERROR(Status)) {
          return Status;
        }
      }
    }
  }

  return SFI_SUCCESS;
}

static bool
SbsaTransferListHasCxlPort (
  const XFERLIST_HEADER *Tl
  )
{
  const void                    *PciePtr;
  uint32_t                      PcieSize;
  XFERLIST_PCIE_TOPOLOGY_HEADER PcieHdr;
  const uint8_t                 *PortBytes;
  uint32_t                      Idx;

  PciePtr  = NULL;
  PcieSize = 0U;
  if (XferListFindFirst(Tl, XFERLIST_TAG_PCIE_TOPOLOGY, &PciePtr, &PcieSize) != SFI_SUCCESS ||
      PcieSize < sizeof(PcieHdr)) {
    return false;
  }
  SfiMemCopy(&PcieHdr, PciePtr, sizeof(PcieHdr));
  PortBytes = (const uint8_t *)PciePtr + sizeof(PcieHdr);
  for (Idx = 0U;
       Idx < PcieHdr.PortCount &&
       sizeof(PcieHdr) + (Idx + 1U) * sizeof(XFERLIST_PCIE_ROOT_PORT_DESC) <= PcieSize;
       Idx++) {
    XFERLIST_PCIE_ROOT_PORT_DESC Port;

    SfiMemCopy(&Port, PortBytes + Idx * sizeof(Port), sizeof(Port));
    if ((Port.Flags & XFERLIST_PCIE_PORT_FLAG_ENABLED) != 0U &&
        (Port.Flags & XFERLIST_PCIE_PORT_FLAG_CXL) != 0U) {
      return true;
    }
  }
  return false;
}

static SFIStatus
StagePostPciInit (
  SFI_OUTPUT_ENVELOPE *Out
  )
{
  XFERLIST_HEADER                     *Tl;
  const void                          *PciePtr;
  uint32_t                            PcieSize;
  XFERLIST_PCIE_TOPOLOGY_HEADER       PcieHdr;
  uint64_t                            EcamBase;
  uint16_t                            Segment;
  uint8_t                             StartBus;
  uint8_t                             EndBus;
  SFIStatus                           Status;

  if (Out->TransferListAddr == 0ULL || Out->TransferListSize < sizeof(XFERLIST_HEADER)) {
    return SFI_STATUS_BUFFER_TOO_SMALL;
  }
  Tl = (XFERLIST_HEADER *)(uintptr_t)Out->TransferListAddr;
  Status = XferListValidate(Tl, Out->TransferListSize);
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  EcamBase = SBSA_DEFAULT_ECAM_BASE;
  Segment  = 0U;
  StartBus = 0U;
  EndBus   = 255U;

  if (gHwFacts != NULL && gHwFacts->PcieEcamBase != 0ULL) {
    EcamBase = gHwFacts->PcieEcamBase;
  } else {
    PciePtr  = NULL;
    PcieSize = 0U;
    if (XferListFindFirst(Tl, XFERLIST_TAG_PCIE_TOPOLOGY, &PciePtr, &PcieSize) == SFI_SUCCESS &&
        PcieSize >= sizeof(PcieHdr)) {
      SfiMemCopy(&PcieHdr, PciePtr, sizeof(PcieHdr));
      if (PcieHdr.EcamBase != 0ULL) {
        EcamBase = PcieHdr.EcamBase;
        Segment  = PcieHdr.Segment;
        StartBus = PcieHdr.StartBus;
        EndBus   = PcieHdr.EndBus;
      }
    }
  }

  Status = OpenSfiAppendAcpiMcfg(Tl, EcamBase, Segment, StartBus, EndBus);
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  if (SbsaTransferListHasCxlPort(Tl)) {
    Status = OpenSfiAppendAcpiCedt(Tl, 0U, 1U, EcamBase + 0x0FF00000ULL, 0x10000ULL);
    if (SFI_IS_ERROR(Status)) {
      return Status;
    }
  }
  return SFI_SUCCESS;
}

SFIStatus
InitializeSilicon (
  void     *SFIInput,
  void     *SFIOutput,
  uint32_t InitStageID
  )
{
  SFI_INPUT_ENVELOPE  *In;
  SFI_OUTPUT_ENVELOPE *Out;
  SFIStatus           Status;

  In  = (SFI_INPUT_ENVELOPE *)SFIInput;
  Out = (SFI_OUTPUT_ENVELOPE *)SFIOutput;

  Status = ValidateEnvelopes(In, Out);
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  if (!CheckArmSbsaSoc()) {
    return SFI_STATUS_UNSUPPORTED_SOC;
  }

  Out->StructVersion    = SFI_ENVELOPE_VERSION_1;
  Out->TotalSize        = (uint32_t)sizeof(SFI_OUTPUT_ENVELOPE);
  Out->ExecutionProfile = SFI_EXEC_PROFILE_COPROCESSOR_PRE_AP;

  switch (InitStageID) {
    case SFI_INIT_STAGE_LIB_INIT:
      Out->RequiredWorkingMem = 0ULL; /* Stateless; zero persistent heap required */
      Out->RecommendedTlSize  = 16384U;
      Out->Flags              = SFI_OUTPUT_FLAG_ZERO_SMC_ACTIVE;
      return SFI_SUCCESS;

    case SFI_STAGE_MEM_INIT:
      return StageMemInit(In, Out);

    case SFI_STAGE_SI_RECONFIG:
      return StageSiReconfig(In, Out);

    case SFI_STAGE_RESET_REQUEST:
      return SFI_STATUS_UNSUPPORTED_STAGE;

    case SFI_STAGE_POST_PCI_INIT:
      return StagePostPciInit(Out);

    case SFI_STAGE_PREPARE_FOR_OS_HANDOFF:
      return SFI_SUCCESS;

    case SFI_STAGE_EXIT_HOST_FW:
      Out->Flags |= SFI_OUTPUT_FLAG_HARDWARE_LOCKED;
      return SFI_SUCCESS;

    default:
      return SFI_STATUS_UNSUPPORTED_STAGE;
  }
}

SFIStatus
ExecutePostSiliconInitOp (
  void     *SFIInput,
  void     *SFIOutput,
  uint32_t PostInitOpsID
  )
{
  (void)SFIInput;
  (void)SFIOutput;

  /* FAS v0.5 Section 7.5: Uniform hardware SoC enforcement across ALL APIs */
  if (!CheckArmSbsaSoc()) {
    return SFI_STATUS_UNSUPPORTED_SOC;
  }

  switch (PostInitOpsID) {
    case SFI_POST_INIT_OP_SMM_LOCK:
    case SFI_POST_INIT_OP_END_OF_POST:
    case SFI_POST_INIT_OP_TELEMETRY_SYNC:
    case SFI_POST_INIT_OP_LOCKDOWN:
      return SFI_SUCCESS;

    default:
      return SFI_STATUS_UNSUPPORTED_OP;
  }
}

static const SFI_STAGE_ENTRY mQemuSbsaStages[] = {
  { SFI_INIT_STAGE_LIB_INIT,          SFI_STAGE_FLAG_OPTIONAL,      "LIB_INIT (Sizing & Profile)" },
  { SFI_STAGE_MEM_INIT,               SFI_STAGE_FLAG_PRE_COMPLETED, "OSIP.MIP (BL2 Memory/CPU/GIC)" },
  { SFI_STAGE_SI_RECONFIG,            SFI_STAGE_FLAG_PRE_COMPLETED, "OSIP.ARP (BL2 PCIe Topology)" },
  { SFI_STAGE_POST_PCI_INIT,          0U,                           "OSIP.PPI (ACPI MCFG Ready Table)" },
  { SFI_STAGE_PREPARE_FOR_OS_HANDOFF, 0U,                           "OSIP.OSL (Prepare OS Handoff)" },
  { SFI_STAGE_EXIT_HOST_FW,           0U,                           "OSIP.OSL (Exit Host FW)" }
};

static const SFI_STAGE_MANIFEST mQemuSbsaManifest = {
  SFI_MANIFEST_VERSION_1,
  SFI_EXEC_PROFILE_COPROCESSOR_PRE_AP,
  "qemu-sbsa-arm64",
  (uint32_t)(sizeof(mQemuSbsaStages) / sizeof(mQemuSbsaStages[0])),
  mQemuSbsaStages
};

const SFI_STAGE_MANIFEST *
GetSiliconStageManifest (
  void
  )
{
  return &mQemuSbsaManifest;
}
