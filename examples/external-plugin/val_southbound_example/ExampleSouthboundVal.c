/** @file
 *  Reference Out-of-Tree Southbound Adapter VAL Implementation.
 *
 *  Demonstrates the exact Northbound/Southbound boundary:
 *    - Northbound: FAS v0.5 InitializeSilicon() / ExecutePostSiliconInitOp()
 *      + normative Firmware Handoff v2 (0x4A0FB10B) Transfer List.
 *    - Southbound: Translates UPCI_BLOB / UPCI_SIGNED_HEADER into native
 *      silicon input structs (NATIVE_SILICON_CONFIG), invokes native silicon
 *      init, and harvests native output HOBs into Transfer List tags.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include "ExampleSouthboundVal.h"
#include <opensfi/OpenSfiDemoPubKey.h>
#include <opensfi/OpenSfiSmbiosAcpi.h>

#define EXAMPLE_EXPECTED_SOC_ID  0x0C5F0001U

static const uint8_t             *gStaticBlob = NULL;
static size_t                    gStaticBlobSize = 0U;
static NATIVE_SILICON_HOB_SUMMARY gNativeState;

#ifdef OPENSFI_HOST_TEST
static EXAMPLE_SOC_ID_HOOK gTestSocIdHook = NULL;

void
ExampleValSetTestSocIdHook (
  EXAMPLE_SOC_ID_HOOK Hook
  )
{
  gTestSocIdHook = Hook;
}
#endif

static void
LocalZero (
  void   *Dst,
  size_t Len
  )
{
  uint8_t *P;
  size_t  I;

  P = (uint8_t *)Dst;
  for (I = 0U; I < Len; I++) {
    P[I] = 0U;
  }
}

static void
LocalCopy (
  void       *Dst,
  const void *Src,
  size_t     Len
  )
{
  uint8_t       *D;
  const uint8_t *S;
  size_t        I;

  D = (uint8_t *)Dst;
  S = (const uint8_t *)Src;
  for (I = 0U; I < Len; I++) {
    D[I] = S[I];
  }
}

static void
LocalStrnCopy (
  char       *Dst,
  const char *Src,
  size_t     DstCap
  )
{
  size_t I;

  if (DstCap == 0U) {
    return;
  }
  for (I = 0U; I + 1U < DstCap && Src[I] != '\0'; I++) {
    Dst[I] = Src[I];
  }
  Dst[I] = '\0';
}

void
ExampleValSetStaticPolicy (
  const uint8_t *Blob,
  size_t        BlobSize
  )
{
  gStaticBlob     = Blob;
  gStaticBlobSize = BlobSize;
}

static bool
VerifyHardwareSocIdentity (
  void
  )
{
  uint32_t SocId;

#ifdef OPENSFI_HOST_TEST
  SocId = (gTestSocIdHook != NULL) ? gTestSocIdHook() : 0U;
#else
  /* Real hardware reads silicon ID MSR / MIDR_EL1 / MCH PCI VID:DID here. */
  SocId = 0U;
#endif
  return (SocId == EXAMPLE_EXPECTED_SOC_ID);
}

/* Stand-in for native silicon memory/IO initialization */
static void
SouthboundInvokeNativeMemInit (
  const NATIVE_SILICON_CONFIG *Cfg,
  NATIVE_SILICON_HOB_SUMMARY  *HobOut
  )
{
  HobOut->DramBase            = 0x0000000080000000ULL;
  HobOut->DramSize            = 0x0000000400000000ULL; /* 16 GiB */
  HobOut->EcamBase            = 0x00000000C0000000ULL;
  HobOut->CpuCount            = 64U;
  HobOut->TrainedDdrSpeedMtps = (Cfg->DdrMaxSpeedMtps > 0U) ? Cfg->DdrMaxSpeedMtps : 4800U;
  HobOut->Locked              = false;
}

static SFIStatus
TranslateUpciToNativeConfig (
  const SFI_INPUT_ENVELOPE      *In,
  NATIVE_SILICON_CONFIG         *NativeCfg,
  XFERLIST_UPCI_PROVENANCE_DESC *ProvOut,
  uint32_t                      *OutFlags
  )
{
  const uint8_t           *ActiveBlob;
  size_t                  ActiveSize;
  UPCI_VERIFY_POLICY      VerifyPol;
  UPCI_WIRE_HEADER        Hdr;
  UPCI_WIRE_ITERATOR      Iter;
  uint16_t                TagID;
  const void              *Payload;
  uint32_t                PayloadSize;
  bool                    Authenticated;
  SFIStatus               St;

  LocalZero(NativeCfg, sizeof(*NativeCfg));
  LocalZero(ProvOut, sizeof(*ProvOut));
  NativeCfg->DdrMaxSpeedMtps = 4800U;
  ActiveBlob                 = NULL;
  ActiveSize                 = 0U;
  Authenticated              = false;

  LocalZero(&VerifyPol, sizeof(VerifyPol));
  VerifyPol.Ed25519PubKey      = gOpenSfiDemoEd25519PubKey;
  VerifyPol.MinRollbackVersion = 1U;
  VerifyPol.RequireSignature   = false;

  if (In->PayloadAddr != 0ULL && In->PayloadSize > 0U &&
      (In->PayloadFormat == SFI_PAYLOAD_FORMAT_UPCI_WIRE ||
       In->PayloadFormat == SFI_PAYLOAD_FORMAT_UPCI_HYBRID)) {
    St = UpciWireUnwrapAndValidate(
      (const void *)(uintptr_t)In->PayloadAddr,
      (size_t)In->PayloadSize,
      &VerifyPol,
      &ActiveBlob,
      &ActiveSize,
      &Authenticated,
      NULL
      );
    if (St == SFI_SUCCESS) {
      *OutFlags            |= SFI_OUTPUT_FLAG_DYNAMIC_POLICY;
      ProvOut->PolicySource = XFERLIST_UPCI_SOURCE_DYNAMIC_WIRE;
      if (Authenticated) {
        ProvOut->Flags |= XFERLIST_UPCI_FLAG_AUTHENTICATED;
      }
    } else {
      if ((In->Flags & SFI_INPUT_FLAG_STRICT_POLICY) != 0U) {
        return SFI_STATUS_SECURITY_VIOLATION;
      }
      *OutFlags            |= SFI_OUTPUT_FLAG_DEGRADED_FALLBACK;
      ProvOut->PolicySource = XFERLIST_UPCI_SOURCE_DEGRADED_FALLBACK;
      if (gStaticBlob != NULL && UpciWireValidate(gStaticBlob, gStaticBlobSize) == SFI_SUCCESS) {
        ActiveBlob = gStaticBlob;
        ActiveSize = gStaticBlobSize;
      }
    }
  } else if (gStaticBlob != NULL && UpciWireValidate(gStaticBlob, gStaticBlobSize) == SFI_SUCCESS) {
    ActiveBlob            = gStaticBlob;
    ActiveSize            = gStaticBlobSize;
    *OutFlags            |= SFI_OUTPUT_FLAG_STATIC_FALLBACK;
    ProvOut->PolicySource = XFERLIST_UPCI_SOURCE_STATIC_FALLBACK;
  } else {
    *OutFlags            |= SFI_OUTPUT_FLAG_STATIC_FALLBACK;
    ProvOut->PolicySource = XFERLIST_UPCI_SOURCE_NONE;
    LocalStrnCopy(ProvOut->BoardName, "example-southbound-default", sizeof(ProvOut->BoardName));
    return SFI_SUCCESS;
  }

  if (ActiveBlob == NULL) {
    LocalStrnCopy(ProvOut->BoardName, "example-southbound-safe", sizeof(ProvOut->BoardName));
    return SFI_SUCCESS;
  }

  LocalCopy(&Hdr, ActiveBlob, sizeof(Hdr));
  ProvOut->SchemaVersion = Hdr.Version;
  ProvOut->WireCrc32     = Hdr.Crc32;
  ProvOut->WireLength    = Hdr.TotalLength;
  ProvOut->TagCount      = Hdr.TagCount;
  ProvOut->Flags        |= Hdr.Flags;
  LocalStrnCopy(ProvOut->BoardName, "example-upci-board", sizeof(ProvOut->BoardName));

  if (UpciWireIterInit(ActiveBlob, ActiveSize, &Iter) == SFI_SUCCESS) {
    while (UpciWireIterNext(&Iter, &TagID, &Payload, &PayloadSize)) {
      if (TagID == UPCI_WIRE_TAG_PLATFORM_META && PayloadSize >= sizeof(UPCI_WIRE_PLATFORM_META)) {
        UPCI_WIRE_PLATFORM_META Meta;

        LocalCopy(&Meta, Payload, sizeof(Meta));
        LocalStrnCopy(ProvOut->BoardName, Meta.BoardName, sizeof(ProvOut->BoardName));
      } else if (TagID == UPCI_WIRE_TAG_MEMORY_POLICY && PayloadSize >= sizeof(UPCI_WIRE_MEMORY_POLICY)) {
        UPCI_WIRE_MEMORY_POLICY Mp;

        LocalCopy(&Mp, Payload, sizeof(Mp));
        if (Mp.MaxSpeedMtps > 0U) {
          NativeCfg->DdrMaxSpeedMtps = Mp.MaxSpeedMtps;
        }
      } else if (TagID == UPCI_WIRE_TAG_PCIE_PORT && PayloadSize >= sizeof(UPCI_WIRE_PCIE_PORT) &&
                 NativeCfg->ActivePortCount < 8U) {
        UPCI_WIRE_PCIE_PORT Wp;
        uint8_t             Idx;

        LocalCopy(&Wp, Payload, sizeof(Wp));
        Idx                         = NativeCfg->ActivePortCount++;
        NativeCfg->PortMaxGen[Idx]  = Wp.MaxGen;
        NativeCfg->PortWidth[Idx]   = Wp.LaneWidth;
        NativeCfg->PortSlotId[Idx]  = Wp.PhysicalSlotNumber;
        NativeCfg->PortFlags[Idx]   = Wp.Flags;
        LocalStrnCopy(NativeCfg->PortName[Idx], Wp.PortName, sizeof(NativeCfg->PortName[Idx]));
        if ((Wp.Flags & UPCI_PORT_FLAG_ENABLED) != 0U &&
            (Wp.Flags & UPCI_PORT_FLAG_CXL_SUPPORTED) != 0U) {
          NativeCfg->CxlEnabled = 1U;
        }
      }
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
  SFI_INPUT_ENVELOPE            *In;
  SFI_OUTPUT_ENVELOPE           *Out;
  XFERLIST_HEADER               *Tl;
  NATIVE_SILICON_CONFIG         NativeCfg;
  XFERLIST_UPCI_PROVENANCE_DESC Prov;
  SFIStatus                     St;

  In  = (SFI_INPUT_ENVELOPE *)SFIInput;
  Out = (SFI_OUTPUT_ENVELOPE *)SFIOutput;
  if (In == NULL || Out == NULL) {
    return SFI_STATUS_INVALID_PARAMETER;
  }
  if (In->StructVersion != SFI_ENVELOPE_VERSION_1 || In->TotalSize < sizeof(SFI_INPUT_ENVELOPE)) {
    return SFI_STATUS_INVALID_FORMAT;
  }
  if (In->OutputCapacity < sizeof(SFI_OUTPUT_ENVELOPE)) {
    return SFI_STATUS_OUT_OF_MEMORY;
  }
  if (!VerifyHardwareSocIdentity()) {
    return SFI_STATUS_UNSUPPORTED_SOC;
  }

  Out->StructVersion    = SFI_ENVELOPE_VERSION_1;
  Out->TotalSize        = (uint32_t)sizeof(SFI_OUTPUT_ENVELOPE);
  Out->ExecutionProfile = SFI_EXEC_PROFILE_HOST_ORCHESTRATED;

  if (InitStageID == SFI_INIT_STAGE_LIB_INIT) {
    Out->RequiredWorkingMem = 0ULL;
    Out->RecommendedTlSize  = 16384U;
    return SFI_SUCCESS;
  }
  if (InitStageID == SFI_STAGE_RESET_REQUEST) {
    Out->Flags |= SFI_OUTPUT_FLAG_RESET_PENDING;
    return SFI_STATUS_RESET_REQUIRED;
  }
  if (InitStageID == SFI_STAGE_PREPARE_FOR_OS_HANDOFF) {
    return SFI_SUCCESS;
  }
  if (InitStageID == SFI_STAGE_EXIT_HOST_FW) {
    Out->Flags |= SFI_OUTPUT_FLAG_HARDWARE_LOCKED;
    return SFI_SUCCESS;
  }

  if (Out->TransferListAddr == 0ULL || Out->TransferListSize < sizeof(XFERLIST_HEADER)) {
    return SFI_STATUS_BUFFER_TOO_SMALL;
  }
  Tl = (XFERLIST_HEADER *)(uintptr_t)Out->TransferListAddr;
  St = XferListValidate(Tl, Out->TransferListSize);
  if (SFI_IS_ERROR(St)) {
    return St;
  }

  if (InitStageID == SFI_STAGE_MEM_INIT) {
    St = TranslateUpciToNativeConfig(In, &NativeCfg, &Prov, &Out->Flags);
    if (SFI_IS_ERROR(St)) {
      return St;
    }
    SouthboundInvokeNativeMemInit(&NativeCfg, &gNativeState);

    St = XferListAddResource(Tl, XferResourceSystemMemory, gNativeState.DramBase, gNativeState.DramSize, 0x07U);
    if (SFI_IS_ERROR(St)) {
      return St;
    }
    St = OpenSfiAppendSmbiosType17(
      Tl, 0x1700U, gNativeState.DramSize, gNativeState.TrainedDdrSpeedMtps,
      "DIMM_A0", "SOCKET_0", "OCP-openSFI", Prov.BoardName
      );
    if (SFI_IS_ERROR(St)) {
      return St;
    }
    St = XferListAddBootMode(Tl, 0U);
    if (SFI_IS_ERROR(St)) {
      return St;
    }
    return XferListAppend(Tl, XFERLIST_TAG_UPCI_PROVENANCE, &Prov, (uint32_t)sizeof(Prov));
  }

  if (InitStageID == SFI_STAGE_SI_RECONFIG) {
    XFERLIST_PCIE_TOPOLOGY_HEADER PcieHdr;
    XFERLIST_PCIE_ROOT_PORT_DESC  Ports[8];
    uint8_t                       Idx;

    St = TranslateUpciToNativeConfig(In, &NativeCfg, &Prov, &Out->Flags);
    if (SFI_IS_ERROR(St)) {
      return St;
    }
    LocalZero(&PcieHdr, sizeof(PcieHdr));
    LocalZero(Ports, sizeof(Ports));
    PcieHdr.EcamBase  = (gNativeState.EcamBase != 0ULL) ? gNativeState.EcamBase : 0xC0000000ULL;
    PcieHdr.EcamSize  = 0x10000000ULL;
    PcieHdr.EndBus    = 255U;
    if (NativeCfg.ActivePortCount == 0U) {
      NativeCfg.ActivePortCount = 1U;
      NativeCfg.PortMaxGen[0]   = 4U;
      NativeCfg.PortWidth[0]    = 16U;
      NativeCfg.PortSlotId[0]   = 1U;
      NativeCfg.PortFlags[0]    = UPCI_PORT_FLAG_ENABLED;
      LocalStrnCopy(NativeCfg.PortName[0], "DEFAULT_SLOT_0", sizeof(NativeCfg.PortName[0]));
    }
    PcieHdr.PortCount = NativeCfg.ActivePortCount;
    for (Idx = 0U; Idx < NativeCfg.ActivePortCount; Idx++) {
      Ports[Idx].PortIndex          = Idx;
      Ports[Idx].Device             = (uint8_t)(Idx + 1U);
      Ports[Idx].MaxSpeedGen        = NativeCfg.PortMaxGen[Idx];
      Ports[Idx].MaxLinkWidth       = NativeCfg.PortWidth[Idx];
      Ports[Idx].PhysicalSlotNumber = NativeCfg.PortSlotId[Idx];
      Ports[Idx].Flags              = XFERLIST_PCIE_PORT_FLAG_SLOT_IMPL;
      if ((NativeCfg.PortFlags[Idx] & UPCI_PORT_FLAG_ENABLED) != 0U) {
        Ports[Idx].Flags |= XFERLIST_PCIE_PORT_FLAG_ENABLED;
      }
      if ((NativeCfg.PortFlags[Idx] & UPCI_PORT_FLAG_CXL_SUPPORTED) != 0U) {
        Ports[Idx].Flags |= XFERLIST_PCIE_PORT_FLAG_CXL;
      }
      LocalStrnCopy(Ports[Idx].SlotDesignation, NativeCfg.PortName[Idx], sizeof(Ports[Idx].SlotDesignation));
    }
    return XferListAppendSplit(
      Tl, XFERLIST_TAG_PCIE_TOPOLOGY,
      &PcieHdr, (uint32_t)sizeof(PcieHdr),
      Ports, (uint32_t)NativeCfg.ActivePortCount * (uint32_t)sizeof(XFERLIST_PCIE_ROOT_PORT_DESC)
      );
  }

  if (InitStageID == SFI_STAGE_POST_PCI_INIT) {
    uint64_t Ecam;

    Ecam = (gNativeState.EcamBase != 0ULL) ? gNativeState.EcamBase : 0xC0000000ULL;
    return OpenSfiAppendAcpiMcfg(Tl, Ecam, 0U, 0U, 255U);
  }

  return SFI_STATUS_UNSUPPORTED_STAGE;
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
  if (!VerifyHardwareSocIdentity()) {
    return SFI_STATUS_UNSUPPORTED_SOC;
  }
  switch (PostInitOpsID) {
    case SFI_POST_INIT_OP_SMM_LOCK:
    case SFI_POST_INIT_OP_END_OF_POST:
    case SFI_POST_INIT_OP_LOCKDOWN:
      gNativeState.Locked = true;
      return SFI_SUCCESS;
    default:
      return SFI_STATUS_UNSUPPORTED_OP;
  }
}

static const SFI_STAGE_ENTRY mExampleStages[] = {
  { SFI_INIT_STAGE_LIB_INIT,          SFI_STAGE_FLAG_OPTIONAL, "LIB_INIT" },
  { SFI_STAGE_MEM_INIT,               0U,                      "OSIP.MIP (Southbound Mem)" },
  { SFI_STAGE_SI_RECONFIG,            0U,                      "OSIP.ARP (Southbound PCIe)" },
  { SFI_STAGE_POST_PCI_INIT,          0U,                      "OSIP.PPI (ACPI MCFG)" },
  { SFI_STAGE_PREPARE_FOR_OS_HANDOFF, 0U,                      "OSIP.OSL (Prepare OS)" },
  { SFI_STAGE_EXIT_HOST_FW,           0U,                      "OSIP.OSL (Exit FW)" }
};

static const SFI_STAGE_MANIFEST mExampleManifest = {
  SFI_MANIFEST_VERSION_1,
  SFI_EXEC_PROFILE_HOST_ORCHESTRATED,
  "example-southbound-val",
  (uint32_t)(sizeof(mExampleStages) / sizeof(mExampleStages[0])),
  mExampleStages
};

const SFI_STAGE_MANIFEST *
GetSiliconStageManifest (
  void
  )
{
  return &mExampleManifest;
}
