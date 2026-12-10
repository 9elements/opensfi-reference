/** @file
 *  CTS Runner for QEMU x86_64 Q35 VAL.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include "CtsV05.h"
#include "../vals/qemu_q35/QemuQ35Val.h"
#include <string.h>

static bool     gSimQ35Present = true;
static uint32_t gSimCpuCount   = 4U;
static bool     gSimPxbCxl     = false;
static uint32_t gSimSltCap     = (1U << 19); /* Slot 1 */
static uint32_t gSimLnkCtl     = 0U;
static uint32_t gSimSltCtl     = 0U;
static uint32_t gSimLnkCtl2    = 5U;

static uint32_t
MockPciRead32 (
  uint8_t  Bus,
  uint8_t  Dev,
  uint8_t  Func,
  uint16_t Reg
  )
{
  if (Bus == 0U && Dev == 0U && Func == 0U) {
    if (Reg == 0x00U) {
      return gSimQ35Present ? ((QEMU_Q35_MCH_DEVICE_ID << 16) | QEMU_Q35_MCH_VENDOR_ID)
                            : 0x12378086U; /* i440fx mismatch */
    }
    if (Reg == 0x60U) {
      return 0xB0000001U; /* PCIEXBAR enabled at 0xB0000000 */
    }
    return 0U;
  }
  /* Simulate one PCIe Root Port at 00:01.0 */
  if (Bus == 0U && Dev == 1U && Func == 0U) {
    switch (Reg) {
      case 0x00U: return 0x000C1B36U; /* QEMU pcie-root-port */
      case 0x04U: return 0x00100007U; /* Cap list bit set */
      case 0x08U: return 0x06040000U; /* PCI-to-PCI bridge */
      case 0x0CU: return 0x00010000U; /* Single-function bridge */
      case 0x34U: return 0x00000040U; /* Cap pointer 0x40 */
      case 0x40U: return (4U << 20) | 0x10U; /* PCIe Root Port */
      case 0x4CU: return (16U << 4) | 5U;    /* Gen5 x16 cap */
      case 0x50U: return (((16U << 4) | 5U) << 16) | (gSimLnkCtl & 0xFFFFU);
      case 0x54U: return gSimSltCap;
      case 0x58U: return gSimSltCtl & 0xFFFFU;
      case 0x70U: return gSimLnkCtl2 & 0xFFFFU;
      default:    return 0U;
    }
  }
  /* Optional simulated QEMU pxb-cxl (00:06.0) + cxl-rp (40:00.0) */
  if (gSimPxbCxl && Bus == 0U && Dev == 6U && Func == 0U) {
    return (Reg == 0x00U) ? 0x00111B36U : 0U;
  }
  if (gSimPxbCxl && Bus == 0x40U && Dev == 0U && Func == 0U) {
    switch (Reg) {
      case 0x00U: return 0x70758086U; /* QEMU cxl-rp */
      case 0x04U: return 0x00100007U;
      case 0x08U: return 0x06040000U;
      case 0x0CU: return 0x00010000U;
      case 0x34U: return 0x00000040U;
      case 0x40U: return (4U << 20) | 0x10U;
      case 0x4CU: return (16U << 4) | 5U;
      case 0x50U: return (((16U << 4) | 5U) << 16);
      case 0x54U: return (10U << 19);
      default:    return 0U;
    }
  }
  return 0xFFFFFFFFU;
}

static void
MockPciWrite32 (
  uint8_t  Bus,
  uint8_t  Dev,
  uint8_t  Func,
  uint16_t Reg,
  uint32_t Val
  )
{
  if (Bus == 0U && Dev == 1U && Func == 0U) {
    if (Reg == 0x50U) {
      gSimLnkCtl = Val & 0xFFFFU;
    } else if (Reg == 0x54U) {
      gSimSltCap = Val;
    } else if (Reg == 0x58U) {
      gSimSltCtl = Val & 0xFFFFU;
    } else if (Reg == 0x70U) {
      gSimLnkCtl2 = Val & 0xFFFFU;
    }
  }
}

static uint64_t MockLowRam(void)  { return 2048ULL * 1024ULL * 1024ULL; }
static uint64_t MockHighRam(void) { return 0ULL; }
static uint32_t MockCpus(void)    { return gSimCpuCount; }

static const QEMU_Q35_TEST_HW_OPS gMockOps = {
  MockPciRead32,
  MockPciWrite32,
  MockLowRam,
  MockHighRam,
  MockCpus,
  NULL
};

static void
SetQ35SocMode (
  bool Supported
  )
{
  gSimQ35Present = Supported;
  gSimCpuCount   = 4U;
  gSimPxbCxl     = false;
  QemuQ35ValSetTestHwOps(&gMockOps);
}

static bool
TestQ35Scale256CpusAndLiveCxl (
  void
  )
{
  static uint8_t                TlBuf[32768];
  XFERLIST_HEADER               *Tl;
  SFI_INPUT_ENVELOPE            In;
  SFI_OUTPUT_ENVELOPE           Out;
  XFERLIST_ITERATOR             Iter;
  uint32_t                      TagId;
  const void                    *Payload;
  uint32_t                      PayloadSize;
  uint32_t                      CpuFound;
  bool                          CxlResFound;
  bool                          CxlNumaFound;
  bool                          CxlPortFound;

  gSimQ35Present = true;
  gSimCpuCount   = 256U;
  gSimPxbCxl     = true;
  QemuQ35ValSetTestHwOps(&gMockOps);

  Tl = (XFERLIST_HEADER *)TlBuf;
  if (XferListInit(Tl, sizeof(TlBuf)) != SFI_SUCCESS) {
    return false;
  }
  In.StructVersion  = SFI_ENVELOPE_VERSION_1;
  In.TotalSize      = (uint32_t)sizeof(In);
  In.OutputCapacity = (uint32_t)sizeof(Out);
  In.Flags          = SFI_INPUT_FLAG_ALLOW_FALLBACK;
  In.VendorID       = SFI_VENDOR_QEMU_VIRT;
  In.PayloadFormat  = SFI_PAYLOAD_FORMAT_NONE;
  In.Iteration      = 0U;
  In.TempRamBase    = 0ULL;
  In.TempRamSize    = 0ULL;
  In.WorkingMemBase = 0ULL;
  In.WorkingMemSize = 0ULL;
  In.PayloadAddr    = 0ULL;
  In.PayloadSize    = 0U;
  In.Reserved       = 0U;

  Out.TransferListAddr = (uint64_t)(uintptr_t)Tl;
  Out.TransferListSize = sizeof(TlBuf);
  if (InitializeSilicon(&In, &Out, SFI_STAGE_MEM_INIT) != SFI_SUCCESS) {
    return false;
  }
  if (InitializeSilicon(&In, &Out, SFI_STAGE_SI_RECONFIG) != SFI_SUCCESS) {
    return false;
  }
  if (InitializeSilicon(&In, &Out, SFI_STAGE_POST_PCI_INIT) != SFI_SUCCESS) {
    return false;
  }
  if (XferListValidate(Tl, sizeof(TlBuf)) != SFI_SUCCESS) {
    return false;
  }

  CpuFound     = 0U;
  CxlResFound  = false;
  CxlNumaFound = false;
  CxlPortFound = false;
  if (XferListIterInit(Tl, &Iter) != SFI_SUCCESS) {
    return false;
  }
  while (XferListIterNext(&Iter, &TagId, &Payload, &PayloadSize)) {
    if (TagId == XFERLIST_TAG_CPU_TOPOLOGY) {
      const XFERLIST_CPU_TOPOLOGY_HEADER *Hdr = (const XFERLIST_CPU_TOPOLOGY_HEADER *)Payload;
      CpuFound = Hdr->NumCpus;
    } else if (TagId == XFERLIST_TAG_RESOURCE_DESCRIPTOR) {
      const XFERLIST_RESOURCE_DESCRIPTOR *Res = (const XFERLIST_RESOURCE_DESCRIPTOR *)Payload;
      if (Res->Type == XferResourceCxlMemory) {
        CxlResFound = true;
      }
    } else if (TagId == XFERLIST_TAG_NUMA_AFFINITY) {
      const XFERLIST_NUMA_AFFINITY_DESC *Numa = (const XFERLIST_NUMA_AFFINITY_DESC *)Payload;
      if (Numa->DomainType == XFERLIST_NUMA_DOMAIN_CXL) {
        CxlNumaFound = true;
      }
    } else if (TagId == XFERLIST_TAG_PCIE_TOPOLOGY) {
      const XFERLIST_PCIE_TOPOLOGY_HEADER *Ph = (const XFERLIST_PCIE_TOPOLOGY_HEADER *)Payload;
      const XFERLIST_PCIE_ROOT_PORT_DESC  *Pp = (const XFERLIST_PCIE_ROOT_PORT_DESC *)(Ph + 1);
      uint32_t I;
      for (I = 0U; I < Ph->PortCount; I++) {
        if (Pp[I].Bus == 0x40U && (Pp[I].Flags & XFERLIST_PCIE_PORT_FLAG_CXL) != 0U) {
          CxlPortFound = true;
        }
      }
    }
  }
  return (CpuFound == 256U && CxlResFound && CxlNumaFound && CxlPortFound);
}

static SFIStatus
CtsRollbackRead (
  void     *Context,
  uint32_t *FloorOut
  )
{
  *FloorOut = *(const uint32_t *)Context;
  return SFI_SUCCESS;
}

static SFIStatus
CtsRollbackCommit (
  void     *Context,
  uint32_t NewFloor
  )
{
  uint32_t *Floor;

  Floor = (uint32_t *)Context;
  if (NewFloor <= *Floor) {
    return SFI_STATUS_SECURITY_VIOLATION;
  }
  *Floor = NewFloor;
  return SFI_SUCCESS;
}

static bool
TestQ35InjectedRollbackStore (
  void
  )
{
  static uint8_t                TlBuf[32768];
  uint8_t                       WireBuf[64];
  UPCI_WIRE_HEADER              WireHdr;
  SFI_INPUT_ENVELOPE            In;
  SFI_OUTPUT_ENVELOPE           Out;
  UPCI_ROLLBACK_STORE           Store;
  uint32_t                      Floor;
  XFERLIST_HEADER               *Tl;
  const void                    *Payload;
  uint32_t                      PayloadSize;
  XFERLIST_UPCI_PROVENANCE_DESC Prov;

  SetQ35SocMode(true);
  memset(&WireHdr, 0, sizeof(WireHdr));
  WireHdr.Magic       = UPCI_WIRE_MAGIC;
  WireHdr.Version     = UPCI_WIRE_VERSION_2;
  WireHdr.TotalLength = (uint32_t)sizeof(WireHdr);
  WireHdr.Crc32       = UpciWireCalculateCrc32(WireBuf, 0U);
  memcpy(WireBuf, &WireHdr, sizeof(WireHdr));

  Floor             = 2U;
  Store.Context     = &Floor;
  Store.ReadFloor   = CtsRollbackRead;
  Store.CommitFloor = CtsRollbackCommit;

  memset(&In, 0, sizeof(In));
  memset(&Out, 0, sizeof(Out));
  Tl = (XFERLIST_HEADER *)TlBuf;
  if (XferListInit(Tl, (uint32_t)sizeof(TlBuf)) != SFI_SUCCESS) {
    return false;
  }
  In.StructVersion     = SFI_ENVELOPE_VERSION_1;
  In.TotalSize         = (uint32_t)sizeof(In);
  In.OutputCapacity    = (uint32_t)sizeof(Out);
  In.Flags             = SFI_INPUT_FLAG_ALLOW_FALLBACK;
  In.PayloadFormat     = SFI_PAYLOAD_FORMAT_UPCI_WIRE;
  In.PayloadAddr       = (uint64_t)(uintptr_t)WireBuf;
  In.PayloadSize       = (uint32_t)sizeof(WireHdr);
  In.RollbackStoreAddr = (uint64_t)(uintptr_t)&Store;
  Out.TransferListAddr = (uint64_t)(uintptr_t)Tl;
  Out.TransferListSize = (uint32_t)sizeof(TlBuf);

  /* Unsigned dynamic policy must be rejected when NV rollback store is active */
  if (InitializeSilicon(&In, &Out, SFI_STAGE_MEM_INIT) != SFI_SUCCESS) {
    return false;
  }
  if (XferListFindFirst(Tl, XFERLIST_TAG_UPCI_PROVENANCE, &Payload, &PayloadSize) != SFI_SUCCESS ||
      PayloadSize < sizeof(Prov)) {
    return false;
  }
  memcpy(&Prov, Payload, sizeof(Prov));
  return (Prov.PolicySource == XFERLIST_UPCI_SOURCE_DEGRADED_FALLBACK &&
          (Prov.Flags & XFERLIST_UPCI_FLAG_NV_ROLLBACK_ACTIVE) != 0U &&
          (Prov.Flags & XFERLIST_UPCI_FLAG_UNSIGNED_REJECT) != 0U &&
          (((Prov.Flags & XFERLIST_UPCI_RB_FLOOR_MASK) >> XFERLIST_UPCI_RB_FLOOR_SHIFT) == 2U));
}

int
main (
  void
  )
{
  int Rc;

  Rc = RunOpenSfiCtsV05("QEMU x86_64 Q35 VAL", SetQ35SocMode);
  if (Rc != 0) {
    return Rc;
  }
  if (!TestQ35Scale256CpusAndLiveCxl()) {
    return 1;
  }
  if (!TestQ35InjectedRollbackStore()) {
    return 1;
  }
  return 0;
}
