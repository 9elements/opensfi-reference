/** @file
 *  Zero-SMC SbsaQemu HardwareInfoLib backed strictly by Firmware Handoff v2
 *  openSFI Transfer List entries (tags 0x1003, 0x1005, 0x1006, 0x1008).
 *
 *  Links zero ArmMonitorLib / SMC code. Platform-agnostic core shared by
 *  PeiSbsaQemuHardwareInfoLib (locates gOpenSfiArmTransferListPpiGuid) and
 *  DxeSbsaQemuHardwareInfoLib (locates gOpenSfiTransferListHobGuid /
 *  gOpenSfiArmTransferListHobGuid).
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include <Base.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/PcdLib.h>
#include <Library/HardwareInfoLib.h>
#include <opensfi/OpenSfi.h>

CONST XFERLIST_HEADER *
EFIAPI
SbsaQemuLocateTransferList (
  VOID
  );

STATIC
CONST XFERLIST_HEADER *
GetValidTransferList (
  VOID
  )
{
  CONST XFERLIST_HEADER  *Tl;

  Tl = SbsaQemuLocateTransferList ();
  if (Tl == NULL) {
    return NULL;
  }
  if (XferListValidate (Tl, Tl->TotalSize) != SFI_SUCCESS) {
    DEBUG ((DEBUG_ERROR, "[openSFI-HwInfo] Transfer List @ 0x%p failed validation\n", Tl));
    return NULL;
  }
  return Tl;
}

UINT32
GetCpuCount (
  VOID
  )
{
  CONST XFERLIST_HEADER         *Tl;
  CONST VOID                    *Payload;
  UINT32                        PayloadSize;
  XFERLIST_CPU_TOPOLOGY_HEADER  CpuHdr;

  Tl = GetValidTransferList ();
  if (Tl != NULL &&
      XferListFindFirst (Tl, XFERLIST_TAG_CPU_TOPOLOGY, &Payload, &PayloadSize) == SFI_SUCCESS &&
      PayloadSize >= sizeof (CpuHdr)) {
    CopyMem (&CpuHdr, Payload, sizeof (CpuHdr));
    return CpuHdr.NumCpus;
  }

  DEBUG ((DEBUG_ERROR, "[openSFI-HwInfo] CPU topology tag 0x1005 missing\n"));
  return 0U;
}

UINT64
GetMpidr (
  IN UINTN  CpuId
  )
{
  CONST XFERLIST_HEADER         *Tl;
  CONST VOID                    *Payload;
  UINT32                        PayloadSize;
  XFERLIST_CPU_TOPOLOGY_HEADER  CpuHdr;
  XFERLIST_CPU_CORE_ENTRY       Core;

  Tl = GetValidTransferList ();
  if (Tl != NULL &&
      XferListFindFirst (Tl, XFERLIST_TAG_CPU_TOPOLOGY, &Payload, &PayloadSize) == SFI_SUCCESS &&
      PayloadSize >= sizeof (CpuHdr)) {
    CopyMem (&CpuHdr, Payload, sizeof (CpuHdr));
    if (CpuId < CpuHdr.NumCpus &&
        sizeof (CpuHdr) + (CpuId + 1U) * sizeof (Core) <= PayloadSize) {
      CopyMem (
        &Core,
        (CONST UINT8 *)Payload + sizeof (CpuHdr) + CpuId * sizeof (Core),
        sizeof (Core)
        );
      return Core.HardwareID;
    }
  }

  return (UINT64)CpuId;
}

UINT64
GetCpuNumaNode (
  IN UINTN  CpuId
  )
{
  CONST XFERLIST_HEADER         *Tl;
  CONST VOID                    *Payload;
  UINT32                        PayloadSize;
  XFERLIST_CPU_TOPOLOGY_HEADER  CpuHdr;
  XFERLIST_CPU_CORE_ENTRY       Core;

  Tl = GetValidTransferList ();
  if (Tl != NULL &&
      XferListFindFirst (Tl, XFERLIST_TAG_CPU_TOPOLOGY, &Payload, &PayloadSize) == SFI_SUCCESS &&
      PayloadSize >= sizeof (CpuHdr)) {
    CopyMem (&CpuHdr, Payload, sizeof (CpuHdr));
    if (CpuId < CpuHdr.NumCpus &&
        sizeof (CpuHdr) + (CpuId + 1U) * sizeof (Core) <= PayloadSize) {
      CopyMem (
        &Core,
        (CONST UINT8 *)Payload + sizeof (CpuHdr) + CpuId * sizeof (Core),
        sizeof (Core)
        );
      return (UINT64)Core.NumaNodeID;
    }
  }

  return 0ULL;
}

UINT32
GetMemNodeCount (
  VOID
  )
{
  CONST XFERLIST_HEADER  *Tl;
  XFERLIST_ITERATOR      Iter;
  UINT32                 TagId;
  CONST VOID             *Payload;
  UINT32                 PayloadSize;
  UINT32                 Count;

  Count = 0U;
  Tl    = GetValidTransferList ();
  if (Tl == NULL || XferListIterInit (Tl, &Iter) != SFI_SUCCESS) {
    return 0U;
  }

  while (XferListIterNext (&Iter, &TagId, &Payload, &PayloadSize)) {
    if (TagId == XFERLIST_TAG_RESOURCE_DESCRIPTOR &&
        PayloadSize >= sizeof (XFERLIST_RESOURCE_DESCRIPTOR)) {
      XFERLIST_RESOURCE_DESCRIPTOR  Res;

      CopyMem (&Res, Payload, sizeof (Res));
      if (Res.Type == (UINT32)XferResourceSystemMemory) {
        Count++;
      }
    }
  }

  return Count;
}

STATIC
UINT32
LookupMemoryNumaNode (
  IN CONST XFERLIST_HEADER  *Tl,
  IN UINT64                 BaseAddress
  )
{
  XFERLIST_ITERATOR  Iter;
  UINT32             TagId;
  CONST VOID         *Payload;
  UINT32             PayloadSize;

  if (XferListIterInit (Tl, &Iter) != SFI_SUCCESS) {
    return 0U;
  }

  while (XferListIterNext (&Iter, &TagId, &Payload, &PayloadSize)) {
    if (TagId == XFERLIST_TAG_NUMA_AFFINITY &&
        PayloadSize >= sizeof (XFERLIST_NUMA_AFFINITY_DESC)) {
      XFERLIST_NUMA_AFFINITY_DESC  Numa;

      CopyMem (&Numa, Payload, sizeof (Numa));
      if (Numa.DomainType == XFERLIST_NUMA_DOMAIN_MEMORY &&
          Numa.BaseAddress == BaseAddress) {
        return Numa.ProximityDomain;
      }
    }
  }
  return 0U;
}

VOID
GetMemInfo (
  IN  UINTN       MemoryId,
  OUT MemoryInfo  *MemInfo
  )
{
  CONST XFERLIST_HEADER  *Tl;
  XFERLIST_ITERATOR      Iter;
  UINT32                 TagId;
  CONST VOID             *Payload;
  UINT32                 PayloadSize;
  UINTN                  Idx;

  ZeroMem (MemInfo, sizeof (*MemInfo));

  Tl = GetValidTransferList ();
  if (Tl == NULL || XferListIterInit (Tl, &Iter) != SFI_SUCCESS) {
    return;
  }

  Idx = 0U;
  while (XferListIterNext (&Iter, &TagId, &Payload, &PayloadSize)) {
    if (TagId == XFERLIST_TAG_RESOURCE_DESCRIPTOR &&
        PayloadSize >= sizeof (XFERLIST_RESOURCE_DESCRIPTOR)) {
      XFERLIST_RESOURCE_DESCRIPTOR  Res;

      CopyMem (&Res, Payload, sizeof (Res));
      if (Res.Type == (UINT32)XferResourceSystemMemory) {
        if (Idx == MemoryId) {
          MemInfo->AddressBase = Res.PhysicalStart;
          MemInfo->AddressSize = Res.ResourceLength;
          MemInfo->NodeId      = LookupMemoryNumaNode (Tl, Res.PhysicalStart);
          return;
        }
        Idx++;
      }
    }
  }
}

UINT64
GetNumaNodeCount (
  VOID
  )
{
  UINT64      Arg;
  UINT32      Index;
  UINT32      NumberNumaNodes;
  UINT32      NumberMemNodes;
  UINT32      NumCores;
  MemoryInfo  MemInfo;

  NumberNumaNodes = 0U;
  NumCores        = GetCpuCount ();
  NumberMemNodes  = GetMemNodeCount ();

  for (Index = 0U; Index < NumCores; Index++) {
    Arg = GetCpuNumaNode (Index);
    if ((NumberNumaNodes == 0U) || (NumberNumaNodes < (Arg + 1ULL))) {
      NumberNumaNodes = (UINT32)(Arg + 1ULL);
    }
  }

  for (Index = 0U; Index < NumberMemNodes; Index++) {
    GetMemInfo (Index, &MemInfo);
    if ((NumberNumaNodes == 0U) || (NumberNumaNodes < (MemInfo.NodeId + 1U))) {
      NumberNumaNodes = MemInfo.NodeId + 1U;
    }
  }

  return (UINT64)NumberNumaNodes;
}

VOID
GetCpuTopology (
  OUT CpuTopology  *CpuTopo
  )
{
  CONST XFERLIST_HEADER         *Tl;
  CONST VOID                    *Payload;
  UINT32                        PayloadSize;
  XFERLIST_CPU_TOPOLOGY_HEADER  CpuHdr;

  ZeroMem (CpuTopo, sizeof (*CpuTopo));

  Tl = GetValidTransferList ();
  if (Tl != NULL &&
      XferListFindFirst (Tl, XFERLIST_TAG_CPU_TOPOLOGY, &Payload, &PayloadSize) == SFI_SUCCESS &&
      PayloadSize >= sizeof (CpuHdr)) {
    CopyMem (&CpuHdr, Payload, sizeof (CpuHdr));
    CpuTopo->Sockets  = CpuHdr.Sockets;
    CpuTopo->Clusters = CpuHdr.Clusters;
    CpuTopo->Cores    = CpuHdr.CoresPerCluster;
    CpuTopo->Threads  = CpuHdr.ThreadsPerCore;
  }
}

VOID
GetGicInformation (
  OUT GicInfo  *GicInfo
  )
{
  CONST XFERLIST_HEADER         *Tl;
  CONST VOID                    *Payload;
  UINT32                        PayloadSize;
  XFERLIST_INTERRUPT_CTRL_DESC  Intc;

  GicInfo->DistributorBase   = PcdGet64 (PcdGicDistributorBase);
  GicInfo->RedistributorBase = PcdGet64 (PcdGicRedistributorsBase);
  GicInfo->ItsBase           = PcdGet64 (PcdGicItsBase);

  Tl = GetValidTransferList ();
  if (Tl != NULL &&
      XferListFindFirst (Tl, XFERLIST_TAG_INTERRUPT_CTRL, &Payload, &PayloadSize) == SFI_SUCCESS &&
      PayloadSize >= sizeof (Intc)) {
    CopyMem (&Intc, Payload, sizeof (Intc));
    if (Intc.ControllerType == XFERLIST_INTC_TYPE_GICV3) {
      if (Intc.BaseAddr0 != 0ULL) {
        GicInfo->DistributorBase = (UINTN)Intc.BaseAddr0;
      }
      if (Intc.BaseAddr1 != 0ULL) {
        GicInfo->RedistributorBase = (UINTN)Intc.BaseAddr1;
      }
      GicInfo->ItsBase = (UINTN)Intc.BaseAddr2;
    }
  }
}

VOID
GetPlatformVersion (
  OUT PlatformVersion  *PlatVer
  )
{
  CONST XFERLIST_HEADER         *Tl;
  CONST VOID                    *Payload;
  UINT32                        PayloadSize;
  XFERLIST_INTERRUPT_CTRL_DESC  Intc;

  PlatVer->Major = 0U;
  PlatVer->Minor = 0U;

  Tl = GetValidTransferList ();
  if (Tl != NULL &&
      XferListFindFirst (Tl, XFERLIST_TAG_INTERRUPT_CTRL, &Payload, &PayloadSize) == SFI_SUCCESS &&
      PayloadSize >= sizeof (Intc)) {
    CopyMem (&Intc, Payload, sizeof (Intc));
    PlatVer->Major = Intc.VersionMajor;
    PlatVer->Minor = Intc.VersionMinor;
  }
}
