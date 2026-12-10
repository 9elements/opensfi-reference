/** @file
 *  openSFI FAS v0.5 Conformance Test Suite (CTS) — 16 Normative Tests.
 *
 *  Verifies:
 *    - FAS v0.5 Chapters 7, 8, 9, 10 (SoC invariance, statelessness, manifest)
 *    - Firmware Handoff v2 (0x4A0FB10B) checksum & tag namespace isolation
 *    - Ready SMBIOS Type 17 & ACPI MCFG integrity
 *    - UPCI v0.2 dynamic wire ingestion, strict rejection, & degraded fallback
 *    - Transfer List buffer bounds & canary integrity
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include "CtsV05.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static CTS_SOC_MODE_FN gSetSocMode = NULL;

static void
InitBaseEnvelopes (
  SFI_INPUT_ENVELOPE  *In,
  SFI_OUTPUT_ENVELOPE *Out,
  XFERLIST_HEADER     *Tl,
  uint32_t            TlSize
  )
{
  memset(In, 0, sizeof(*In));
  memset(Out, 0, sizeof(*Out));
  In->StructVersion  = SFI_ENVELOPE_VERSION_1;
  In->TotalSize      = (uint32_t)sizeof(*In);
  In->OutputCapacity = (uint32_t)sizeof(*Out);
  In->Flags          = SFI_INPUT_FLAG_ALLOW_FALLBACK;

  if (Tl != NULL && TlSize >= sizeof(XFERLIST_HEADER)) {
    XferListInit(Tl, TlSize);
    Out->TransferListAddr = (uint64_t)(uintptr_t)Tl;
    Out->TransferListSize = TlSize;
  }
}

static size_t
BuildValidUpciBlob (
  uint8_t  *Buf,
  size_t   Cap,
  uint8_t  MaxGen,
  uint32_t PowerMw
  )
{
  UPCI_WIRE_HEADER        Hdr;
  UPCI_WIRE_TAG_HEADER    TagHdr;
  UPCI_WIRE_PLATFORM_META Meta;
  UPCI_WIRE_PCIE_PORT     Port;
  size_t                  Off;

  if (Cap < 256U) {
    return 0U;
  }
  memset(Buf, 0, Cap);
  Off = sizeof(UPCI_WIRE_HEADER);

  /* Tag 1: Platform Metadata */
  memset(&Meta, 0, sizeof(Meta));
  Meta.BoardRevision = 1U;
  Meta.SocketCount   = 1U;
  strncpy(Meta.BoardName, "cts-dynamic-board", sizeof(Meta.BoardName) - 1U);
  strncpy(Meta.ChassisType, "1U", sizeof(Meta.ChassisType) - 1U);

  TagHdr.TagID    = UPCI_WIRE_TAG_PLATFORM_META;
  TagHdr.Reserved = 0U;
  TagHdr.Length   = (uint32_t)sizeof(Meta);
  memcpy(Buf + Off, &TagHdr, sizeof(TagHdr));
  Off += sizeof(TagHdr);
  memcpy(Buf + Off, &Meta, sizeof(Meta));
  Off += sizeof(Meta);

  /* Tag 2: PCIe Port Policy */
  memset(&Port, 0, sizeof(Port));
  Port.SocketID           = 0U;
  Port.ControllerID       = 0U;
  Port.PortIndex          = 0U;
  Port.StartLane          = 0U;
  Port.LaneWidth          = 4U;
  Port.BifurcationMode    = UPCI_BIFUR_X4X4X4X4;
  Port.MaxGen             = MaxGen;
  Port.Flags              = UPCI_PORT_FLAG_ENABLED | UPCI_PORT_FLAG_HOTPLUG_MANAGED;
  Port.PhysicalSlotNumber = 7U;
  Port.SlotPowerLimitMw   = PowerMw;
  strncpy(Port.PortName, "CTS_NVME_SLOT0", sizeof(Port.PortName) - 1U);

  TagHdr.TagID    = UPCI_WIRE_TAG_PCIE_PORT;
  TagHdr.Reserved = 0U;
  TagHdr.Length   = (uint32_t)sizeof(Port);
  memcpy(Buf + Off, &TagHdr, sizeof(TagHdr));
  Off += sizeof(TagHdr);
  memcpy(Buf + Off, &Port, sizeof(Port));
  Off += sizeof(Port);

  memset(&Hdr, 0, sizeof(Hdr));
  Hdr.Magic       = UPCI_WIRE_MAGIC;
  Hdr.Version     = UPCI_WIRE_VERSION_2;
  Hdr.TotalLength = (uint32_t)Off;
  Hdr.TargetSocID = 0U;
  Hdr.TagCount    = 2U;
  Hdr.Flags       = 0U;
  Hdr.Crc32       = UpciWireCalculateCrc32(
    Buf + sizeof(UPCI_WIRE_HEADER),
    Off - sizeof(UPCI_WIRE_HEADER)
    );
  memcpy(Buf, &Hdr, sizeof(Hdr));
  return Off;
}

static bool
Cts01_NullParameters (
  void
  )
{
  SFI_INPUT_ENVELOPE  In;
  SFI_OUTPUT_ENVELOPE Out;

  gSetSocMode(true);
  InitBaseEnvelopes(&In, &Out, NULL, 0U);
  if (InitializeSilicon(NULL, &Out, SFI_INIT_STAGE_LIB_INIT) != SFI_STATUS_INVALID_PARAMETER) {
    return false;
  }
  if (InitializeSilicon(&In, NULL, SFI_INIT_STAGE_LIB_INIT) != SFI_STATUS_INVALID_PARAMETER) {
    return false;
  }
  return true;
}

static bool
Cts02_EnvelopeAndOutputCapacityChecks (
  void
  )
{
  SFI_INPUT_ENVELOPE  In;
  SFI_OUTPUT_ENVELOPE Out;

  gSetSocMode(true);
  InitBaseEnvelopes(&In, &Out, NULL, 0U);
  In.StructVersion = 0xDEADBEEFU;
  if (InitializeSilicon(&In, &Out, SFI_INIT_STAGE_LIB_INIT) != SFI_STATUS_INVALID_FORMAT) {
    return false;
  }

  InitBaseEnvelopes(&In, &Out, NULL, 0U);
  In.OutputCapacity = 4U;
  if (InitializeSilicon(&In, &Out, SFI_INIT_STAGE_LIB_INIT) != SFI_STATUS_OUT_OF_MEMORY) {
    return false;
  }
  return true;
}

static bool
Cts03_SocMismatchOnInit (
  void
  )
{
  SFI_INPUT_ENVELOPE  In;
  SFI_OUTPUT_ENVELOPE Out;

  gSetSocMode(false);
  InitBaseEnvelopes(&In, &Out, NULL, 0U);
  return InitializeSilicon(&In, &Out, SFI_INIT_STAGE_LIB_INIT) == SFI_STATUS_UNSUPPORTED_SOC;
}

static bool
Cts04_SocMismatchUniformOnPostOp (
  void
  )
{
  SFI_INPUT_ENVELOPE  In;
  SFI_OUTPUT_ENVELOPE Out;

  gSetSocMode(false);
  InitBaseEnvelopes(&In, &Out, NULL, 0U);
  return ExecutePostSiliconInitOp(&In, &Out, SFI_POST_INIT_OP_SMM_LOCK) == SFI_STATUS_UNSUPPORTED_SOC;
}

static bool
Cts05_StageManifestValidity (
  void
  )
{
  const SFI_STAGE_MANIFEST *M;
  uint32_t                 I;

  M = GetSiliconStageManifest();
  if (M == NULL || M->ManifestVersion != SFI_MANIFEST_VERSION_1 ||
      M->StageCount == 0U || M->Stages == NULL || M->TargetName == NULL) {
    return false;
  }
  for (I = 0U; I < M->StageCount; I++) {
    if (M->Stages[I].StageName == NULL || strlen(M->Stages[I].StageName) == 0U) {
      return false;
    }
  }
  return true;
}

static bool
Cts06_LibInitSizingAndProfile (
  void
  )
{
  SFI_INPUT_ENVELOPE  In;
  SFI_OUTPUT_ENVELOPE Out;

  gSetSocMode(true);
  InitBaseEnvelopes(&In, &Out, NULL, 0U);
  if (InitializeSilicon(&In, &Out, SFI_INIT_STAGE_LIB_INIT) != SFI_SUCCESS) {
    return false;
  }
  return (Out.RecommendedTlSize >= 4096U &&
          Out.TotalSize == sizeof(SFI_OUTPUT_ENVELOPE));
}

static bool
Cts07_MemInitTransferListChecksum (
  void
  )
{
  SFI_INPUT_ENVELOPE  In;
  SFI_OUTPUT_ENVELOPE Out;
  uint8_t             TlBuf[8192];
  XFERLIST_HEADER     *Tl;

  gSetSocMode(true);
  Tl = (XFERLIST_HEADER *)TlBuf;
  InitBaseEnvelopes(&In, &Out, Tl, sizeof(TlBuf));
  if (InitializeSilicon(&In, &Out, SFI_STAGE_MEM_INIT) != SFI_SUCCESS) {
    return false;
  }
  if (Tl->Signature != XFERLIST_SIGNATURE || Tl->Version != XFERLIST_VERSION) {
    return false;
  }
  return XferListValidate(Tl, sizeof(TlBuf)) == SFI_SUCCESS;
}

static bool
Cts08_TagNamespaceIsolation (
  void
  )
{
  SFI_INPUT_ENVELOPE  In;
  SFI_OUTPUT_ENVELOPE Out;
  uint8_t             TlBuf[8192];
  XFERLIST_HEADER     *Tl;
  XFERLIST_ITERATOR   Iter;
  uint32_t            TagID;
  const void          *Payload;
  uint32_t            Size;
  uint32_t            Count;

  gSetSocMode(true);
  Tl = (XFERLIST_HEADER *)TlBuf;
  InitBaseEnvelopes(&In, &Out, Tl, sizeof(TlBuf));
  if (InitializeSilicon(&In, &Out, SFI_STAGE_MEM_INIT) != SFI_SUCCESS) {
    return false;
  }
  if (InitializeSilicon(&In, &Out, SFI_STAGE_SI_RECONFIG) != SFI_SUCCESS) {
    return false;
  }
  if (InitializeSilicon(&In, &Out, SFI_STAGE_POST_PCI_INIT) != SFI_SUCCESS) {
    return false;
  }

  if (XferListIterInit(Tl, &Iter) != SFI_SUCCESS) {
    return false;
  }
  Count = 0U;
  while (XferListIterNext(&Iter, &TagID, &Payload, &Size)) {
    bool AllowedStdAcpi;
    bool AllowedOpenSfi;
    bool AllowedVendor;

    AllowedStdAcpi = (TagID == XFERLIST_TAG_ACPI_TABLE_AGGREGATE);
    AllowedOpenSfi = (TagID >= XFERLIST_TAG_OPENSFI_MIN && TagID <= XFERLIST_TAG_OPENSFI_MAX);
    AllowedVendor  = (TagID >= XFERLIST_TAG_VENDOR_MIN && TagID <= XFERLIST_TAG_VENDOR_MAX);
    if (!AllowedStdAcpi && !AllowedOpenSfi && !AllowedVendor) {
      return false; /* Tag collision with Arm FH FDT/TPM/HOB! */
    }
    Count++;
  }
  return Count >= 4U;
}

static bool
Cts09_MemInitResourcesAndSmbiosType17 (
  void
  )
{
  SFI_INPUT_ENVELOPE  In;
  SFI_OUTPUT_ENVELOPE Out;
  uint8_t             TlBuf[8192];
  XFERLIST_HEADER     *Tl;
  const void          *Payload;
  uint32_t            Size;
  const uint8_t       *Bytes;
  OPENSFI_SMBIOS_HEADER SmbHdr;

  gSetSocMode(true);
  Tl = (XFERLIST_HEADER *)TlBuf;
  InitBaseEnvelopes(&In, &Out, Tl, sizeof(TlBuf));
  if (InitializeSilicon(&In, &Out, SFI_STAGE_MEM_INIT) != SFI_SUCCESS) {
    return false;
  }

  if (XferListFindFirst(Tl, XFERLIST_TAG_RESOURCE_DESCRIPTOR, &Payload, &Size) != SFI_SUCCESS ||
      Size != sizeof(XFERLIST_RESOURCE_DESCRIPTOR)) {
    return false;
  }

  if (XferListFindFirst(Tl, XFERLIST_TAG_SMBIOS_RECORD, &Payload, &Size) != SFI_SUCCESS ||
      Size < sizeof(OPENSFI_SMBIOS_TYPE17_BODY) + 2U) {
    return false;
  }
  memcpy(&SmbHdr, Payload, sizeof(SmbHdr));
  Bytes = (const uint8_t *)Payload;
  if (SmbHdr.Type != 17U || SmbHdr.Length != sizeof(OPENSFI_SMBIOS_TYPE17_BODY)) {
    return false;
  }
  /* DMTF DSP0134 double-NUL string terminator */
  if (Bytes[Size - 1U] != 0U || Bytes[Size - 2U] != 0U) {
    return false;
  }
  return true;
}

static bool
Cts10_SiReconfigPcieTopology (
  void
  )
{
  SFI_INPUT_ENVELOPE            In;
  SFI_OUTPUT_ENVELOPE           Out;
  uint8_t                       TlBuf[8192];
  XFERLIST_HEADER               *Tl;
  const void                    *Payload;
  uint32_t                      Size;
  XFERLIST_PCIE_TOPOLOGY_HEADER PcieHdr;

  gSetSocMode(true);
  Tl = (XFERLIST_HEADER *)TlBuf;
  InitBaseEnvelopes(&In, &Out, Tl, sizeof(TlBuf));
  if (InitializeSilicon(&In, &Out, SFI_STAGE_SI_RECONFIG) != SFI_SUCCESS) {
    return false;
  }
  if (XferListFindFirst(Tl, XFERLIST_TAG_PCIE_TOPOLOGY, &Payload, &Size) != SFI_SUCCESS ||
      Size < sizeof(XFERLIST_PCIE_TOPOLOGY_HEADER)) {
    return false;
  }
  memcpy(&PcieHdr, Payload, sizeof(PcieHdr));
  return (PcieHdr.EcamBase != 0ULL && PcieHdr.PortCount >= 1U);
}

static bool
Cts11_PostPciReadyAcpiMcfgChecksum (
  void
  )
{
  SFI_INPUT_ENVELOPE  In;
  SFI_OUTPUT_ENVELOPE Out;
  uint8_t             TlBuf[8192];
  XFERLIST_HEADER     *Tl;
  const void          *Payload;
  uint32_t            Size;
  OPENSFI_ACPI_HEADER AcpiHdr;
  const uint8_t       *Bytes;
  uint8_t             Sum;
  uint32_t            I;

  gSetSocMode(true);
  Tl = (XFERLIST_HEADER *)TlBuf;
  InitBaseEnvelopes(&In, &Out, Tl, sizeof(TlBuf));
  if (InitializeSilicon(&In, &Out, SFI_STAGE_POST_PCI_INIT) != SFI_SUCCESS) {
    return false;
  }
  if (XferListFindFirst(Tl, XFERLIST_TAG_ACPI_TABLE_AGGREGATE, &Payload, &Size) != SFI_SUCCESS ||
      Size < sizeof(OPENSFI_ACPI_MCFG_TABLE)) {
    return false;
  }
  memcpy(&AcpiHdr, Payload, sizeof(AcpiHdr));
  if (AcpiHdr.Signature != 0x4746434DU || AcpiHdr.Length != Size) {
    return false;
  }
  Bytes = (const uint8_t *)Payload;
  Sum = 0U;
  for (I = 0U; I < Size; I++) {
    Sum = (uint8_t)(Sum + Bytes[I]);
  }
  return (Sum == 0U);
}

static bool
Cts12_OslAndUnsupportedStageSkip (
  void
  )
{
  SFI_INPUT_ENVELOPE  In;
  SFI_OUTPUT_ENVELOPE Out;
  uint8_t             TlBuf[4096];

  gSetSocMode(true);
  InitBaseEnvelopes(&In, &Out, (XFERLIST_HEADER *)TlBuf, sizeof(TlBuf));
  if (InitializeSilicon(&In, &Out, SFI_STAGE_PREPARE_FOR_OS_HANDOFF) != SFI_SUCCESS) {
    return false;
  }
  if (InitializeSilicon(&In, &Out, SFI_STAGE_EXIT_HOST_FW) != SFI_SUCCESS) {
    return false;
  }
  if ((Out.Flags & SFI_OUTPUT_FLAG_HARDWARE_LOCKED) == 0U) {
    return false;
  }
  return InitializeSilicon(&In, &Out, 0xCAFEU) == SFI_STATUS_UNSUPPORTED_STAGE;
}

static bool
Cts13_PostInitOpsContract (
  void
  )
{
  SFI_INPUT_ENVELOPE  In;
  SFI_OUTPUT_ENVELOPE Out;

  gSetSocMode(true);
  InitBaseEnvelopes(&In, &Out, NULL, 0U);
  if (ExecutePostSiliconInitOp(&In, &Out, SFI_POST_INIT_OP_SMM_LOCK) != SFI_SUCCESS) {
    return false;
  }
  if (ExecutePostSiliconInitOp(&In, &Out, SFI_POST_INIT_OP_END_OF_POST) != SFI_SUCCESS) {
    return false;
  }
  return ExecutePostSiliconInitOp(&In, &Out, 0xBEEFU) == SFI_STATUS_UNSUPPORTED_OP;
}

static bool
Cts14_DynamicUpciWireIngestion (
  void
  )
{
  SFI_INPUT_ENVELOPE            In;
  SFI_OUTPUT_ENVELOPE           Out;
  uint8_t                       TlBuf[8192];
  uint8_t                       WireBuf[256];
  size_t                        WireLen;
  XFERLIST_HEADER               *Tl;
  const void                    *Payload;
  uint32_t                      Size;
  XFERLIST_UPCI_PROVENANCE_DESC Prov;

  gSetSocMode(true);
  Tl = (XFERLIST_HEADER *)TlBuf;
  WireLen = BuildValidUpciBlob(WireBuf, sizeof(WireBuf), 4U, 45000U);
  InitBaseEnvelopes(&In, &Out, Tl, sizeof(TlBuf));
  In.PayloadFormat = SFI_PAYLOAD_FORMAT_UPCI_WIRE;
  In.PayloadAddr   = (uint64_t)(uintptr_t)WireBuf;
  In.PayloadSize   = (uint32_t)WireLen;

  if (InitializeSilicon(&In, &Out, SFI_STAGE_MEM_INIT) != SFI_SUCCESS) {
    return false;
  }
  if ((Out.Flags & SFI_OUTPUT_FLAG_DYNAMIC_POLICY) == 0U) {
    return false;
  }
  if (XferListFindFirst(Tl, XFERLIST_TAG_UPCI_PROVENANCE, &Payload, &Size) != SFI_SUCCESS ||
      Size != sizeof(Prov)) {
    return false;
  }
  memcpy(&Prov, Payload, sizeof(Prov));
  return (Prov.PolicySource == XFERLIST_UPCI_SOURCE_DYNAMIC_WIRE &&
          strcmp(Prov.BoardName, "cts-dynamic-board") == 0);
}

static bool
Cts15_CorruptedUpciStrictAndFallback (
  void
  )
{
  SFI_INPUT_ENVELOPE  In;
  SFI_OUTPUT_ENVELOPE Out;
  uint8_t             TlBuf[8192];
  uint8_t             WireBuf[256];
  size_t              WireLen;
  XFERLIST_HEADER     *Tl;

  gSetSocMode(true);
  WireLen = BuildValidUpciBlob(WireBuf, sizeof(WireBuf), 4U, 45000U);
  WireBuf[WireLen - 1U] ^= 0xFFU; /* Corrupt payload => CRC mismatch */

  /* 1. Strict policy mode must reject with SECURITY_VIOLATION */
  Tl = (XFERLIST_HEADER *)TlBuf;
  InitBaseEnvelopes(&In, &Out, Tl, sizeof(TlBuf));
  In.Flags         = SFI_INPUT_FLAG_STRICT_POLICY;
  In.PayloadFormat = SFI_PAYLOAD_FORMAT_UPCI_WIRE;
  In.PayloadAddr   = (uint64_t)(uintptr_t)WireBuf;
  In.PayloadSize   = (uint32_t)WireLen;
  if (InitializeSilicon(&In, &Out, SFI_STAGE_MEM_INIT) != SFI_STATUS_SECURITY_VIOLATION) {
    return false;
  }

  /* 2. Fallback mode must succeed with DEGRADED_FALLBACK flag */
  InitBaseEnvelopes(&In, &Out, Tl, sizeof(TlBuf));
  In.Flags         = SFI_INPUT_FLAG_ALLOW_FALLBACK;
  In.PayloadFormat = SFI_PAYLOAD_FORMAT_UPCI_WIRE;
  In.PayloadAddr   = (uint64_t)(uintptr_t)WireBuf;
  In.PayloadSize   = (uint32_t)WireLen;
  if (InitializeSilicon(&In, &Out, SFI_STAGE_MEM_INIT) != SFI_SUCCESS) {
    return false;
  }
  return ((Out.Flags & SFI_OUTPUT_FLAG_DEGRADED_FALLBACK) != 0U);
}

static bool
Cts16_TransferListBoundsAndCanaryGuard (
  void
  )
{
  SFI_INPUT_ENVELOPE  In;
  SFI_OUTPUT_ENVELOPE Out;
  uint8_t             Raw[256];
  XFERLIST_HEADER     *Tl;
  uint32_t            I;
  SFIStatus           St;

  gSetSocMode(true);
  memset(Raw, 0xA5, sizeof(Raw));
  Tl = (XFERLIST_HEADER *)(Raw + 32U);
  /* Deliberately tiny 64-byte TL buffer flanked by 0xA5 canaries */
  InitBaseEnvelopes(&In, &Out, Tl, 64U);

  St = InitializeSilicon(&In, &Out, SFI_STAGE_MEM_INIT);
  if (St != SFI_STATUS_TRANSFER_LIST_FULL) {
    return false;
  }
  for (I = 0U; I < 32U; I++) {
    if (Raw[I] != 0xA5U) {
      return false;
    }
  }
  for (I = 96U; I < sizeof(Raw); I++) {
    if (Raw[I] != 0xA5U) {
      return false;
    }
  }
  return true;
}

typedef struct {
  const char *Name;
  bool       (*Fn)(void);
} CTS_CASE;

int
RunOpenSfiCtsV05 (
  const char      *TargetName,
  CTS_SOC_MODE_FN SetSocMode
  )
{
  static const CTS_CASE Cases[] = {
    { "CTS-01: Null Parameter Rejection",                   Cts01_NullParameters },
    { "CTS-02: Envelope Version & OutputCapacity Bounds",   Cts02_EnvelopeAndOutputCapacityChecks },
    { "CTS-03: Hardware SoC Mismatch on InitializeSilicon", Cts03_SocMismatchOnInit },
    { "CTS-04: Uniform SoC Mismatch on PostSiliconInitOp",  Cts04_SocMismatchUniformOnPostOp },
    { "CTS-05: Normative Stage Sequence Manifest Validity", Cts05_StageManifestValidity },
    { "CTS-06: LIB_INIT Sizing Query & Execution Profile",  Cts06_LibInitSizingAndProfile },
    { "CTS-07: OSIP.MIP Firmware Handoff v2 Checksum",      Cts07_MemInitTransferListChecksum },
    { "CTS-08: Tag Namespace Isolation (No Arm FH Clash)",  Cts08_TagNamespaceIsolation },
    { "CTS-09: Resource Descriptors & Ready SMBIOS Type17", Cts09_MemInitResourcesAndSmbiosType17 },
    { "CTS-10: OSIP.ARP PCIe Topology Publication",         Cts10_SiReconfigPcieTopology },
    { "CTS-11: OSIP.PPI Ready ACPI MCFG Checksum",          Cts11_PostPciReadyAcpiMcfgChecksum },
    { "CTS-12: OSIP.OSL Lockdown & Unsupported Stage Skip", Cts12_OslAndUnsupportedStageSkip },
    { "CTS-13: PostSiliconInitOp Contract & Unknown Op",    Cts13_PostInitOpsContract },
    { "CTS-14: Dynamic UPCI Wire v2 Multi-Tag Ingestion",   Cts14_DynamicUpciWireIngestion },
    { "CTS-15: Corrupted UPCI Strict Reject & Fallback",    Cts15_CorruptedUpciStrictAndFallback },
    { "CTS-16: Transfer List Full Bounds & Canary Guard",   Cts16_TransferListBoundsAndCanaryGuard }
  };
  uint32_t Passed;
  uint32_t Failed;
  uint32_t I;
  uint32_t Total;

  gSetSocMode = SetSocMode;
  Passed      = 0U;
  Failed      = 0U;
  Total       = (uint32_t)(sizeof(Cases) / sizeof(Cases[0]));

  printf("=== openSFI FAS v0.5 CTS [%s] ===\n", TargetName);
  for (I = 0U; I < Total; I++) {
    bool Ok;

    Ok = Cases[I].Fn();
    printf("  [%s] %s\n", Ok ? "PASS" : "FAIL", Cases[I].Name);
    if (Ok) {
      Passed++;
    } else {
      Failed++;
    }
  }
  printf("Result: %u/%u passed (%u failed)\n\n", Passed, Total, Failed);
  return (Failed == 0U) ? 0 : 1;
}
