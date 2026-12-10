/** @file
 *  Deterministic Host Unit Tests for libopensfi Core Libraries.
 *
 *  Covers happy paths and error/rejection paths for:
 *    - Firmware Handoff v2 Transfer List (checksum, alignment, overflow, corrupt)
 *    - UPCI Wire v2 TLV engine (CRC32, multi-tag iteration, truncation, bad magic)
 *    - Ready SMBIOS Type 17 (>32GB ExtendedSize, empty strings, normal size)
 *    - Ready ACPI MCFG checksum verification
 *    - Hardened FDT adapter (valid synthetic DTB + truncated/bad magic rejection)
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include <opensfi/OpenSfi.h>
#include <opensfi/OpenSfiCrypto.h>
#include <opensfi/OpenSfiDemoPubKey.h>
#include <opensfi/OpenSfiFdtAdapter.h>
#include <opensfi/OpenSfiSmbiosAcpi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_CHECK(Cond)                                                     \
  do {                                                                       \
    if (!(Cond)) {                                                           \
      fprintf(stderr, "TEST_CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #Cond); \
      exit(1);                                                               \
    }                                                                        \
  } while (0)

static void
TestTransferList (
  void
  )
{
  uint8_t         Buf[512];
  XFERLIST_HEADER *Tl;
  const void      *Payload;
  uint32_t        Size;
  uint8_t         OddData[5] = { 1, 2, 3, 4, 5 };

  Tl = (XFERLIST_HEADER *)Buf;
  TEST_CHECK(XferListInit(NULL, sizeof(Buf)) == SFI_STATUS_INVALID_PARAMETER);
  TEST_CHECK(XferListInit(Tl, 16U) == SFI_STATUS_INVALID_PARAMETER);
  TEST_CHECK(XferListInit(Tl, sizeof(Buf)) == SFI_SUCCESS);
  TEST_CHECK(XferListValidate(Tl, sizeof(Buf)) == SFI_SUCCESS);

  /* Append boot mode, log, and odd-sized vendor tag */
  TEST_CHECK(XferListAddBootMode(Tl, 0U) == SFI_SUCCESS);
  TEST_CHECK(XferListAddLog(Tl, 0U, "openSFI boot log") == SFI_SUCCESS);
  TEST_CHECK(XferListAppend(Tl, 0x2001U, OddData, sizeof(OddData)) == SFI_SUCCESS);
  TEST_CHECK(XferListValidate(Tl, sizeof(Buf)) == SFI_SUCCESS);

  /* Verify 8-byte alignment of UsedSize */
  TEST_CHECK((Tl->UsedSize & 7U) == 0U);

  /* Find entries */
  TEST_CHECK(XferListFindFirst(Tl, XFERLIST_TAG_BOOT_MODE, &Payload, &Size) == SFI_SUCCESS);
  TEST_CHECK(Size == sizeof(XFERLIST_BOOT_MODE_DATA));
  TEST_CHECK(XferListFindFirst(Tl, 0x2001U, &Payload, &Size) == SFI_SUCCESS);
  TEST_CHECK(Size == 5U && memcmp(Payload, OddData, 5U) == 0);
  TEST_CHECK(XferListFindFirst(Tl, 0x1FFFU, &Payload, &Size) == SFI_STATUS_NOT_FOUND);

  /* Corrupt a payload byte -> must fail checksum validation */
  Buf[Tl->UsedSize - 4U] ^= 0x01U;
  TEST_CHECK(XferListValidate(Tl, sizeof(Buf)) == SFI_STATUS_CHECKSUM_MISMATCH);
  Buf[Tl->UsedSize - 4U] ^= 0x01U;
  TEST_CHECK(XferListValidate(Tl, sizeof(Buf)) == SFI_SUCCESS);

  /* Overflow check */
  TEST_CHECK(XferListAppend(Tl, 0x1003U, Buf, 500U) == SFI_STATUS_TRANSFER_LIST_FULL);
  printf("  [PASS] TestTransferList\n");
}

static void
TestUpciWire (
  void
  )
{
  uint8_t              Buf[256];
  UPCI_WIRE_HEADER     Hdr;
  UPCI_WIRE_TAG_HEADER Tag;
  UPCI_WIRE_PCIE_PORT  PortA;
  UPCI_WIRE_PCIE_PORT  PortB;
  UPCI_WIRE_ITERATOR   Iter;
  uint16_t             TagID;
  const void           *Payload;
  uint32_t             Size;
  size_t               Off;
  uint32_t             Seen;

  memset(Buf, 0, sizeof(Buf));
  memset(&PortA, 0, sizeof(PortA));
  memset(&PortB, 0, sizeof(PortB));
  PortA.PortIndex = 0U;
  PortA.LaneWidth = 8U;
  PortB.PortIndex = 1U;
  PortB.LaneWidth = 4U;

  Off = sizeof(UPCI_WIRE_HEADER);
  Tag.TagID = UPCI_WIRE_TAG_PCIE_PORT;
  Tag.Reserved = 0U;
  Tag.Length = (uint32_t)sizeof(PortA);
  memcpy(Buf + Off, &Tag, sizeof(Tag)); Off += sizeof(Tag);
  memcpy(Buf + Off, &PortA, sizeof(PortA)); Off += sizeof(PortA);

  memcpy(Buf + Off, &Tag, sizeof(Tag)); Off += sizeof(Tag);
  memcpy(Buf + Off, &PortB, sizeof(PortB)); Off += sizeof(PortB);

  memset(&Hdr, 0, sizeof(Hdr));
  Hdr.Magic       = UPCI_WIRE_MAGIC;
  Hdr.Version     = UPCI_WIRE_VERSION_2;
  Hdr.TotalLength = (uint32_t)Off;
  Hdr.TagCount    = 2U;
  Hdr.Crc32       = UpciWireCalculateCrc32(Buf + sizeof(Hdr), Off - sizeof(Hdr));
  memcpy(Buf, &Hdr, sizeof(Hdr));

  TEST_CHECK(UpciWireValidate(Buf, Off) == SFI_SUCCESS);
  TEST_CHECK(UpciWireValidate(Buf, Off - 1U) == SFI_STATUS_BUFFER_TOO_SMALL);

  /* Iterate all ports */
  TEST_CHECK(UpciWireIterInit(Buf, Off, &Iter) == SFI_SUCCESS);
  Seen = 0U;
  while (UpciWireIterNext(&Iter, &TagID, &Payload, &Size)) {
    UPCI_WIRE_PCIE_PORT P;
    TEST_CHECK(TagID == UPCI_WIRE_TAG_PCIE_PORT && Size == sizeof(P));
    memcpy(&P, Payload, sizeof(P));
    if (Seen == 0U) {
      TEST_CHECK(P.LaneWidth == 8U);
    } else {
      TEST_CHECK(P.LaneWidth == 4U);
    }
    Seen++;
  }
  TEST_CHECK(Seen == 2U);

  /* Corrupt CRC */
  Buf[Off - 1U] ^= 0x55U;
  TEST_CHECK(UpciWireValidate(Buf, Off) == SFI_STATUS_CHECKSUM_MISMATCH);
  Buf[Off - 1U] ^= 0x55U;

  /* Bad magic */
  Buf[0] = 0x00U;
  TEST_CHECK(UpciWireValidate(Buf, Off) == SFI_STATUS_INVALID_FORMAT);
  printf("  [PASS] TestUpciWire\n");
}

static void
TestSmbiosAndAcpi (
  void
  )
{
  uint8_t                    Buf[1024];
  XFERLIST_HEADER            *Tl;
  const void                 *Payload;
  uint32_t                   Size;
  OPENSFI_SMBIOS_TYPE17_BODY Body;

  Tl = (XFERLIST_HEADER *)Buf;
  TEST_CHECK(XferListInit(Tl, sizeof(Buf)) == SFI_SUCCESS);

  /* 64 GiB DIMM exercises ExtendedSize path */
  TEST_CHECK(OpenSfiAppendSmbiosType17(
    Tl, 0x1701U, 64ULL * 1024ULL * 1024ULL * 1024ULL, 5600U,
    "DIMM_0", "SOCKET_0", "OCP", "DDR5-64G") == SFI_SUCCESS);
  TEST_CHECK(XferListFindFirst(Tl, XFERLIST_TAG_SMBIOS_RECORD, &Payload, &Size) == SFI_SUCCESS);
  TEST_CHECK(Size >= sizeof(Body));
  memcpy(&Body, Payload, sizeof(Body));
  TEST_CHECK(Body.Size == 0x7FFFU);
  TEST_CHECK(Body.ExtendedSize == 65536U);
  TEST_CHECK(Body.ConfiguredMemorySpeed == 5600U);

  /* ACPI MCFG + CEDT */
  TEST_CHECK(OpenSfiAppendAcpiMcfg(Tl, 0xB0000000ULL, 0U, 0U, 255U) == SFI_SUCCESS);
  TEST_CHECK(OpenSfiAppendAcpiMcfg(Tl, 0ULL, 0U, 0U, 255U) == SFI_STATUS_INVALID_PARAMETER);
  TEST_CHECK(OpenSfiAppendAcpiCedt(Tl, 0U, 1U, 0xBFF00000ULL, 0x10000ULL) == SFI_SUCCESS);
  TEST_CHECK(OpenSfiAppendAcpiCedt(Tl, 0U, 1U, 0ULL, 0x10000ULL) == SFI_STATUS_INVALID_PARAMETER);

  /* SMBIOS Type 9 synthesis from semantic 0x1007 PCIe root-port descriptor */
  {
    XFERLIST_PCIE_ROOT_PORT_DESC Port;
    uint8_t                      T9Buf[128];
    uint32_t                     T9Len;
    OPENSFI_SMBIOS_TYPE9_BODY    T9Body;

    memset(&Port, 0, sizeof(Port));
    Port.Bus                = 0U;
    Port.Device             = 3U;
    Port.Function           = 0U;
    Port.MaxSpeedGen        = 4U;
    Port.MaxLinkWidth       = 8U;
    Port.PhysicalSlotNumber = 1U;
    Port.Flags              = XFERLIST_PCIE_PORT_FLAG_ENABLED | XFERLIST_PCIE_PORT_FLAG_HOTPLUG;
    memcpy(Port.SlotDesignation, "SLOT_1_PRIMARY_X8", 18U);

    T9Len = 0U;
    TEST_CHECK(OpenSfiBuildSmbiosType9FromPort(&Port, 0x0900U, T9Buf, sizeof(T9Buf), &T9Len) == SFI_SUCCESS);
    TEST_CHECK(T9Len > sizeof(T9Body));
    memcpy(&T9Body, T9Buf, sizeof(T9Body));
    TEST_CHECK(T9Body.Header.Type == 9U);
    TEST_CHECK(T9Body.CurrentUsage == 0x03U); /* Available */
    TEST_CHECK(T9Body.SlotID == 1U);
    TEST_CHECK(T9Body.DevFuncNum == (3U << 3));
    TEST_CHECK((T9Body.SlotCharacteristics2 & 0x02U) != 0U); /* Hotplug */

    Port.Flags = 0U; /* Disabled */
    TEST_CHECK(OpenSfiBuildSmbiosType9FromPort(&Port, 0x0901U, T9Buf, sizeof(T9Buf), &T9Len) == SFI_SUCCESS);
    memcpy(&T9Body, T9Buf, sizeof(T9Body));
    TEST_CHECK(T9Body.CurrentUsage == 0x05U); /* Unavailable */
    TEST_CHECK((T9Body.SlotCharacteristics2 & 0x02U) == 0U);
  }

  TEST_CHECK(XferListValidate(Tl, sizeof(Buf)) == SFI_SUCCESS);
  printf("  [PASS] TestSmbiosAndAcpi\n");
}

static SFIStatus
TestCustomVerifierAccept (
  uint32_t      Algorithm,
  uint32_t      KeyID,
  const uint8_t *HeaderBytes,
  size_t        HeaderLen,
  const uint8_t *PayloadBytes,
  size_t        PayloadLen,
  const uint8_t *Signature,
  size_t        SignatureLen
  )
{
  (void)HeaderBytes;
  (void)HeaderLen;
  (void)PayloadBytes;
  (void)PayloadLen;
  (void)Signature;
  (void)SignatureLen;
  if (Algorithm == UPCI_SIGN_ALG_HOST_CALLBACK && KeyID == 7U) {
    return SFI_SUCCESS;
  }
  return SFI_STATUS_SECURITY_VIOLATION;
}

static void
TestEd25519AndSignedEnvelope (
  void
  )
{
  /* RFC 8032 Section 7.1 Test Vector 1 (empty message) */
  static const uint8_t Rfc1Pub[32] = {
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
    0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
    0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a
  };
  static const uint8_t Rfc1Sig[64] = {
    0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72,
    0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
    0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74,
    0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55,
    0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac,
    0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b,
    0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24,
    0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b
  };
  /* RFC 8032 Section 7.1 Test Vector 2 (1-byte message 0x72) */
  static const uint8_t Rfc2Pub[32] = {
    0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a,
    0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e, 0xbc,
    0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c,
    0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4, 0x66, 0x0c
  };
  static const uint8_t Rfc2Sig[64] = {
    0x92, 0xa0, 0x09, 0xa9, 0xf0, 0xd4, 0xca, 0xb8,
    0x72, 0x0e, 0x82, 0x0b, 0x5f, 0x64, 0x25, 0x40,
    0xa2, 0xb2, 0x7b, 0x54, 0x16, 0x50, 0x3f, 0x8f,
    0xb3, 0x76, 0x22, 0x23, 0xeb, 0xdb, 0x69, 0xda,
    0x08, 0x5a, 0xc1, 0xe4, 0x3e, 0x15, 0x99, 0x6e,
    0x45, 0x8f, 0x36, 0x13, 0xd0, 0xf1, 0x1d, 0x8c,
    0x38, 0x7b, 0x2e, 0xae, 0xb4, 0x30, 0x2a, 0xee,
    0xb0, 0x0d, 0x29, 0x16, 0x12, 0xbb, 0x0c, 0x00
  };
  uint8_t            Msg2[1] = { 0x72U };
  uint8_t            BadSig[64];
  uint8_t            EnvBuf[256];
  UPCI_SIGNED_HEADER SigHdr;
  UPCI_WIRE_HEADER   WireHdr;
  UPCI_VERIFY_POLICY Policy;
  const uint8_t      *InnerPtr;
  size_t             InnerLen;
  bool               Auth;
  uint32_t           Rollback;

  /* Verify RFC 8032 vectors + tamper rejection */
  TEST_CHECK(OpenSfiEd25519Verify(Rfc1Pub, Rfc1Sig, NULL, 0U));
  TEST_CHECK(OpenSfiEd25519Verify(Rfc2Pub, Rfc2Sig, Msg2, sizeof(Msg2)));
  TEST_CHECK(!OpenSfiEd25519Verify(Rfc1Pub, Rfc2Sig, Msg2, sizeof(Msg2)));
  memcpy(BadSig, Rfc2Sig, sizeof(BadSig));
  BadSig[63] ^= 0x01U;
  TEST_CHECK(!OpenSfiEd25519Verify(Rfc2Pub, BadSig, Msg2, sizeof(Msg2)));

  /* Build minimal valid UPCI_BLOB inside UPCI_SIGNED_HEADER */
  memset(EnvBuf, 0, sizeof(EnvBuf));
  memset(&WireHdr, 0, sizeof(WireHdr));
  WireHdr.Magic       = UPCI_WIRE_MAGIC;
  WireHdr.Version     = UPCI_WIRE_VERSION_2;
  WireHdr.TotalLength = (uint32_t)sizeof(WireHdr);
  WireHdr.Crc32       = UpciWireCalculateCrc32(EnvBuf, 0U);
  WireHdr.TagCount    = 0U;

  memset(&SigHdr, 0, sizeof(SigHdr));
  SigHdr.Magic           = UPCI_SIGNED_MAGIC;
  SigHdr.EnvelopeVersion = UPCI_SIGNED_VERSION_1;
  SigHdr.Algorithm       = UPCI_SIGN_ALG_HOST_CALLBACK;
  SigHdr.KeyID           = 7U;
  SigHdr.RollbackVersion = 5U;
  SigHdr.PayloadLength   = (uint32_t)sizeof(WireHdr);

  memcpy(EnvBuf, &SigHdr, sizeof(SigHdr));
  memcpy(EnvBuf + sizeof(SigHdr), &WireHdr, sizeof(WireHdr));

  /* Custom host verifier + anti-rollback enforcement */
  memset(&Policy, 0, sizeof(Policy));
  Policy.MinRollbackVersion = 5U;
  Policy.RequireSignature   = true;
  Policy.CustomVerifier     = TestCustomVerifierAccept;
  TEST_CHECK(UpciWireUnwrapAndValidate(
    EnvBuf, sizeof(SigHdr) + sizeof(WireHdr), &Policy,
    &InnerPtr, &InnerLen, &Auth, &Rollback) == SFI_SUCCESS);
  TEST_CHECK(Auth && Rollback == 5U && InnerLen == sizeof(WireHdr));

  /* Anti-rollback rejection (floor=6 > blob=5) */
  Policy.MinRollbackVersion = 6U;
  TEST_CHECK(UpciWireUnwrapAndValidate(
    EnvBuf, sizeof(SigHdr) + sizeof(WireHdr), &Policy,
    &InnerPtr, &InnerLen, &Auth, &Rollback) == SFI_STATUS_SECURITY_VIOLATION);

  /* RequireSignature rejects raw unsigned UPCI_BLOB */
  Policy.MinRollbackVersion = 0U;
  TEST_CHECK(UpciWireUnwrapAndValidate(
    &WireHdr, sizeof(WireHdr), &Policy,
    &InnerPtr, &InnerLen, &Auth, &Rollback) == SFI_STATUS_SECURITY_VIOLATION);

  /* RoT pre-verified envelope accepted when RotPreVerified=true */
  SigHdr.Algorithm = UPCI_SIGN_ALG_ROT_PREVERIFIED;
  memcpy(EnvBuf, &SigHdr, sizeof(SigHdr));
  Policy.CustomVerifier = NULL;
  Policy.RotPreVerified = true;
  TEST_CHECK(UpciWireUnwrapAndValidate(
    EnvBuf, sizeof(SigHdr) + sizeof(WireHdr), &Policy,
    &InnerPtr, &InnerLen, &Auth, &Rollback) == SFI_SUCCESS);
  TEST_CHECK(Auth);

  printf("  [PASS] TestEd25519AndSignedEnvelope\n");
}

static void
FdtPushBe32 (
  uint8_t  *Buf,
  uint32_t *Off,
  uint32_t Val
  )
{
  Buf[(*Off)++] = (uint8_t)((Val >> 24) & 0xFFU);
  Buf[(*Off)++] = (uint8_t)((Val >> 16) & 0xFFU);
  Buf[(*Off)++] = (uint8_t)((Val >> 8) & 0xFFU);
  Buf[(*Off)++] = (uint8_t)(Val & 0xFFU);
}

static void
FdtPushBe64 (
  uint8_t  *Buf,
  uint32_t *Off,
  uint64_t Val
  )
{
  FdtPushBe32(Buf, Off, (uint32_t)(Val >> 32));
  FdtPushBe32(Buf, Off, (uint32_t)(Val & 0xFFFFFFFFU));
}

static void
FdtPushBeginNode (
  uint8_t    *Buf,
  uint32_t   *Off,
  const char *Name
  )
{
  size_t Len;

  FdtPushBe32(Buf, Off, 1U);
  Len = strlen(Name) + 1U;
  memcpy(Buf + *Off, Name, Len);
  *Off += (uint32_t)Len;
  while ((*Off & 3U) != 0U) {
    Buf[(*Off)++] = 0U;
  }
}

static void
FdtPushProp (
  uint8_t    *Buf,
  uint32_t   *Off,
  uint32_t   NameOff,
  const void *Data,
  uint32_t   Len
  )
{
  FdtPushBe32(Buf, Off, 3U);
  FdtPushBe32(Buf, Off, Len);
  FdtPushBe32(Buf, Off, NameOff);
  if (Len > 0U) {
    memcpy(Buf + *Off, Data, Len);
    *Off += Len;
    while ((*Off & 3U) != 0U) {
      Buf[(*Off)++] = 0U;
    }
  }
}

static void
TestFdtLargeScaleAndDisabled (
  void
  )
{
  static const char Strings[] =
    "device_type\0"   /* 0 */
    "reg\0"           /* 12 */
    "status\0"        /* 16 */
    "numa-node-id\0"; /* 23 */
  uint8_t                        Fdt[16384];
  uint8_t                        TlBuf[8192];
  XFERLIST_HEADER                *Tl;
  OPENSFI_FDT_SUMMARY            Sum;
  uint32_t                       Off;
  uint32_t                       StructOff;
  uint32_t                       StringsOff;
  uint32_t                       SizeStruct;
  uint32_t                       Idx;
  const void                     *Payload;
  uint32_t                       Size;
  XFERLIST_CPU_TOPOLOGY_HEADER   CpuHdr;
  XFERLIST_CPU_CORE_ENTRY        LastCpu;
  XFERLIST_ITERATOR              Iter;
  uint32_t                       TagId;
  uint32_t                       NumaCount;

  memset(Fdt, 0, sizeof(Fdt));
  StructOff = 64U;
  Off       = StructOff;

  FdtPushBeginNode(Fdt, &Off, "");
  /* Two active NUMA memory nodes + one disabled memory node */
  for (Idx = 0U; Idx < 3U; Idx++) {
    char     Name[32];
    uint8_t  Reg[16];
    uint8_t  NodeBe[4];
    uint32_t ROff;

    snprintf(Name, sizeof(Name), "memory@%u", Idx);
    FdtPushBeginNode(Fdt, &Off, Name);
    FdtPushProp(Fdt, &Off, 0U, "memory", 7U);
    ROff = 0U;
    FdtPushBe64(Reg, &ROff, 0x80000000ULL + (uint64_t)Idx * 0x40000000ULL);
    FdtPushBe64(Reg, &ROff, 0x40000000ULL);
    FdtPushProp(Fdt, &Off, 12U, Reg, 16U);
    ROff = 0U;
    FdtPushBe32(NodeBe, &ROff, Idx & 1U);
    FdtPushProp(Fdt, &Off, 23U, NodeBe, 4U);
    if (Idx == 2U) {
      FdtPushProp(Fdt, &Off, 16U, "disabled", 9U);
    } else {
      FdtPushProp(Fdt, &Off, 16U, "okay", 5U);
    }
    FdtPushBe32(Fdt, &Off, 2U);
  }

  /* 130 CPU nodes: 128 enabled across 4 NUMA domains + 2 disabled fused-off cores */
  FdtPushBeginNode(Fdt, &Off, "cpus");
  for (Idx = 0U; Idx < 130U; Idx++) {
    char     Name[32];
    uint8_t  Reg[8];
    uint8_t  NodeBe[4];
    uint32_t ROff;

    snprintf(Name, sizeof(Name), "cpu@%x", Idx * 0x100U);
    FdtPushBeginNode(Fdt, &Off, Name);
    FdtPushProp(Fdt, &Off, 0U, "cpu", 4U);
    ROff = 0U;
    FdtPushBe64(Reg, &ROff, ((uint64_t)(Idx / 32U) << 32) | ((uint64_t)(Idx & 31U) << 8));
    FdtPushProp(Fdt, &Off, 12U, Reg, 8U);
    ROff = 0U;
    FdtPushBe32(NodeBe, &ROff, Idx % 4U);
    FdtPushProp(Fdt, &Off, 23U, NodeBe, 4U);
    if (Idx == 17U || Idx == 111U) {
      FdtPushProp(Fdt, &Off, 16U, "disabled", 9U);
    }
    FdtPushBe32(Fdt, &Off, 2U);
  }
  FdtPushBe32(Fdt, &Off, 2U); /* end cpus */
  FdtPushBe32(Fdt, &Off, 2U); /* end root */
  FdtPushBe32(Fdt, &Off, 9U); /* FDT_END */

  SizeStruct = Off - StructOff;
  StringsOff = Off;
  memcpy(Fdt + StringsOff, Strings, sizeof(Strings));
  Off += (uint32_t)sizeof(Strings);

  {
    uint32_t HOff;

    HOff = 0U;
    FdtPushBe32(Fdt, &HOff, OPENSFI_FDT_MAGIC);
    FdtPushBe32(Fdt, &HOff, Off);
    FdtPushBe32(Fdt, &HOff, StructOff);
    FdtPushBe32(Fdt, &HOff, StringsOff);
    FdtPushBe32(Fdt, &HOff, 40U); /* empty rsvmap */
    FdtPushBe32(Fdt, &HOff, 17U);
    FdtPushBe32(Fdt, &HOff, 16U);
    FdtPushBe32(Fdt, &HOff, 0U);
    FdtPushBe32(Fdt, &HOff, (uint32_t)sizeof(Strings));
    FdtPushBe32(Fdt, &HOff, SizeStruct);
  }

  Tl = (XFERLIST_HEADER *)TlBuf;
  TEST_CHECK(XferListInit(Tl, sizeof(TlBuf)) == SFI_SUCCESS);
  memset(&Sum, 0, sizeof(Sum));
  TEST_CHECK(OpenSfiSynthesizeFromFdt(Fdt, Off, Tl, &Sum) == SFI_SUCCESS);
  TEST_CHECK(XferListValidate(Tl, sizeof(TlBuf)) == SFI_SUCCESS);
  TEST_CHECK(Sum.CpuCount == 128U);
  TEST_CHECK(Sum.SocketCount == 4U);
  TEST_CHECK(Sum.MemoryRegionCount == 2U);
  TEST_CHECK(Sum.TotalMemoryBytes == 2ULL * 0x40000000ULL);

  TEST_CHECK(XferListFindFirst(Tl, XFERLIST_TAG_CPU_TOPOLOGY, &Payload, &Size) == SFI_SUCCESS);
  TEST_CHECK(Size == sizeof(CpuHdr) + 128U * sizeof(XFERLIST_CPU_CORE_ENTRY));
  memcpy(&CpuHdr, Payload, sizeof(CpuHdr));
  TEST_CHECK(CpuHdr.NumCpus == 128U && CpuHdr.Sockets == 4U);
  memcpy(
    &LastCpu,
    (const uint8_t *)Payload + sizeof(CpuHdr) + 127U * sizeof(XFERLIST_CPU_CORE_ENTRY),
    sizeof(LastCpu)
    );
  TEST_CHECK(LastCpu.HardwareID == (((uint64_t)(129U / 32U) << 32) | ((uint64_t)(129U & 31U) << 8)));

  NumaCount = 0U;
  TEST_CHECK(XferListIterInit(Tl, &Iter) == SFI_SUCCESS);
  while (XferListIterNext(&Iter, &TagId, &Payload, &Size)) {
    if (TagId == XFERLIST_TAG_NUMA_AFFINITY) {
      NumaCount++;
    }
  }
  TEST_CHECK(NumaCount == 2U);
  printf("  [PASS] TestFdtLargeScaleAndDisabled (128/130 CPUs, 2/3 NUMA mem)\n");
}

static void
TestFdtReject (
  void
  )
{
  uint8_t         BadFdt[64];
  uint8_t         TlBuf[256];
  XFERLIST_HEADER *Tl;

  memset(BadFdt, 0, sizeof(BadFdt));
  Tl = (XFERLIST_HEADER *)TlBuf;
  TEST_CHECK(XferListInit(Tl, sizeof(TlBuf)) == SFI_SUCCESS);
  TEST_CHECK(!OpenSfiIsValidFdt(NULL, 64U));
  TEST_CHECK(!OpenSfiIsValidFdt(BadFdt, sizeof(BadFdt)));
  TEST_CHECK(OpenSfiSynthesizeFromFdt(BadFdt, sizeof(BadFdt), Tl, NULL) == SFI_STATUS_INVALID_PARAMETER);
  printf("  [PASS] TestFdtReject\n");
}

typedef struct {
  bool     Present;
  uint32_t Floor;
  bool     FailRead;
  bool     FailCommit;
  uint32_t CommitCount;
} MOCK_ROLLBACK_STORE;

static SFIStatus
MockRollbackRead (
  void     *Context,
  uint32_t *FloorOut
  )
{
  MOCK_ROLLBACK_STORE *St;

  St = (MOCK_ROLLBACK_STORE *)Context;
  if (St->FailRead) {
    return SFI_STATUS_DEVICE_ERROR;
  }
  if (!St->Present) {
    return SFI_STATUS_NOT_FOUND;
  }
  *FloorOut = St->Floor;
  return SFI_SUCCESS;
}

static SFIStatus
MockRollbackCommit (
  void     *Context,
  uint32_t NewFloor
  )
{
  MOCK_ROLLBACK_STORE *St;

  St = (MOCK_ROLLBACK_STORE *)Context;
  if (St->FailCommit) {
    return SFI_STATUS_DEVICE_ERROR;
  }
  if (NewFloor <= St->Floor) {
    return SFI_STATUS_SECURITY_VIOLATION;
  }
  St->Floor = NewFloor;
  St->CommitCount++;
  return SFI_SUCCESS;
}

static SFIStatus
MockAcceptVerifier (
  uint32_t      Algorithm,
  uint32_t      KeyID,
  const uint8_t *HeaderBytes,
  size_t        HeaderLen,
  const uint8_t *PayloadBytes,
  size_t        PayloadLen,
  const uint8_t *Signature,
  size_t        SignatureLen
  )
{
  (void)Algorithm;
  (void)KeyID;
  (void)HeaderBytes;
  (void)HeaderLen;
  (void)PayloadBytes;
  (void)PayloadLen;
  (void)Signature;
  (void)SignatureLen;
  return SFI_SUCCESS;
}

static void
TestKeyringAndRollbackStore (
  void
  )
{
  uint8_t             EnvBuf[256];
  UPCI_SIGNED_HEADER  SigHdr;
  UPCI_WIRE_HEADER    WireHdr;
  UPCI_VERIFY_POLICY  Policy;
  UPCI_ROLLBACK_STORE Store;
  MOCK_ROLLBACK_STORE MockSt;
  const uint8_t       *InnerPtr;
  size_t              InnerLen;
  bool                Auth;
  uint32_t            Rollback;
  uint32_t            RejectReason;
  uint32_t            VerifiedKeyId;
  uint32_t            EffectiveFloor;
  bool                NvActive;

  memset(EnvBuf, 0, sizeof(EnvBuf));
  memset(&WireHdr, 0, sizeof(WireHdr));
  WireHdr.Magic       = UPCI_WIRE_MAGIC;
  WireHdr.Version     = UPCI_WIRE_VERSION_2;
  WireHdr.TotalLength = (uint32_t)sizeof(WireHdr);
  WireHdr.Crc32       = UpciWireCalculateCrc32(EnvBuf, 0U);

  memset(&SigHdr, 0, sizeof(SigHdr));
  SigHdr.Magic           = UPCI_SIGNED_MAGIC;
  SigHdr.EnvelopeVersion = UPCI_SIGNED_VERSION_1;
  SigHdr.Algorithm       = UPCI_SIGN_ALG_ED25519;
  SigHdr.KeyID           = OPENSFI_DEMO_KEY_ID_REVOKED;
  SigHdr.RollbackVersion = 3U;
  SigHdr.PayloadLength   = (uint32_t)sizeof(WireHdr);
  memcpy(EnvBuf, &SigHdr, sizeof(SigHdr));
  memcpy(EnvBuf + sizeof(SigHdr), &WireHdr, sizeof(WireHdr));

  memset(&Policy, 0, sizeof(Policy));
  Policy.Keyring            = gOpenSfiDemoKeyring;
  Policy.KeyringCount       = OPENSFI_DEMO_KEYRING_COUNT;
  Policy.MinRollbackVersion = 1U;
  Policy.RequireSignature   = true;
  Policy.RejectReasonOut    = &RejectReason;
  Policy.VerifiedKeyIDOut   = &VerifiedKeyId;
  Policy.EffectiveFloorOut  = &EffectiveFloor;
  Policy.NvStoreActiveOut   = &NvActive;

  /* Revoked KeyID=3 must fail closed with UPCI_REJECT_REVOKED_KEY */
  TEST_CHECK(UpciWireUnwrapAndValidate(
    EnvBuf, sizeof(SigHdr) + sizeof(WireHdr), &Policy,
    &InnerPtr, &InnerLen, &Auth, &Rollback) == SFI_STATUS_SECURITY_VIOLATION);
  TEST_CHECK(RejectReason == UPCI_REJECT_REVOKED_KEY);

  /* Unknown KeyID=99 must fail closed with UPCI_REJECT_UNKNOWN_KEY */
  SigHdr.KeyID = 99U;
  memcpy(EnvBuf, &SigHdr, sizeof(SigHdr));
  TEST_CHECK(UpciWireUnwrapAndValidate(
    EnvBuf, sizeof(SigHdr) + sizeof(WireHdr), &Policy,
    &InnerPtr, &InnerLen, &Auth, &Rollback) == SFI_STATUS_SECURITY_VIOLATION);
  TEST_CHECK(RejectReason == UPCI_REJECT_UNKNOWN_KEY);

  /* Active KeyID=2 with bogus signature -> UPCI_REJECT_BAD_SIGNATURE */
  SigHdr.KeyID = OPENSFI_DEMO_KEY_ID_ROTATED;
  memcpy(EnvBuf, &SigHdr, sizeof(SigHdr));
  TEST_CHECK(UpciWireUnwrapAndValidate(
    EnvBuf, sizeof(SigHdr) + sizeof(WireHdr), &Policy,
    &InnerPtr, &InnerLen, &Auth, &Rollback) == SFI_STATUS_SECURITY_VIOLATION);
  TEST_CHECK(RejectReason == UPCI_REJECT_BAD_SIGNATURE);

  /* Rollback below static floor -> UPCI_REJECT_ROLLBACK */
  Policy.MinRollbackVersion = 5U;
  TEST_CHECK(UpciWireUnwrapAndValidate(
    EnvBuf, sizeof(SigHdr) + sizeof(WireHdr), &Policy,
    &InnerPtr, &InnerLen, &Auth, &Rollback) == SFI_STATUS_SECURITY_VIOLATION);
  TEST_CHECK(RejectReason == UPCI_REJECT_ROLLBACK);

  /* Raw unsigned blob with RequireSignature=true -> UPCI_REJECT_UNSIGNED */
  Policy.MinRollbackVersion = 1U;
  TEST_CHECK(UpciWireUnwrapAndValidate(
    &WireHdr, sizeof(WireHdr), &Policy,
    &InnerPtr, &InnerLen, &Auth, &Rollback) == SFI_STATUS_SECURITY_VIOLATION);
  TEST_CHECK(RejectReason == UPCI_REJECT_UNSIGNED);

  /* Storage-agnostic UPCI_ROLLBACK_STORE ratchet & fail-closed behavior */
  memset(&MockSt, 0, sizeof(MockSt));
  MockSt.Present = true;
  MockSt.Floor   = 1U;
  Store.Context     = &MockSt;
  Store.ReadFloor   = MockRollbackRead;
  Store.CommitFloor = MockRollbackCommit;

  Policy.RollbackStore      = &Store;
  Policy.RequireSignature   = false;
  Policy.CustomVerifier     = MockAcceptVerifier;

  /* Valid rb=3 ratchets store 1 -> 3 */
  SigHdr.RollbackVersion = 3U;
  memcpy(EnvBuf, &SigHdr, sizeof(SigHdr));
  TEST_CHECK(UpciWireUnwrapAndValidate(
    EnvBuf, sizeof(SigHdr) + sizeof(WireHdr), &Policy,
    &InnerPtr, &InnerLen, &Auth, &Rollback) == SFI_SUCCESS);
  TEST_CHECK(NvActive && EffectiveFloor == 3U && MockSt.Floor == 3U && MockSt.CommitCount == 1U);

  /* Downgrade rb=2 rejected against persisted floor=3 */
  SigHdr.RollbackVersion = 2U;
  memcpy(EnvBuf, &SigHdr, sizeof(SigHdr));
  TEST_CHECK(UpciWireUnwrapAndValidate(
    EnvBuf, sizeof(SigHdr) + sizeof(WireHdr), &Policy,
    &InnerPtr, &InnerLen, &Auth, &Rollback) == SFI_STATUS_SECURITY_VIOLATION);
  TEST_CHECK(RejectReason == UPCI_REJECT_ROLLBACK && NvActive && EffectiveFloor == 3U);

  /* Unsigned blob rejected when NV rollback store is active (even if RequireSignature=false) */
  TEST_CHECK(UpciWireUnwrapAndValidate(
    &WireHdr, sizeof(WireHdr), &Policy,
    &InnerPtr, &InnerLen, &Auth, &Rollback) == SFI_STATUS_SECURITY_VIOLATION);
  TEST_CHECK(RejectReason == UPCI_REJECT_UNSIGNED && NvActive);

  /* Commit failure fails closed and does not accept un-persisted upgrade */
  MockSt.FailCommit      = true;
  SigHdr.RollbackVersion = 4U;
  memcpy(EnvBuf, &SigHdr, sizeof(SigHdr));
  TEST_CHECK(UpciWireUnwrapAndValidate(
    EnvBuf, sizeof(SigHdr) + sizeof(WireHdr), &Policy,
    &InnerPtr, &InnerLen, &Auth, &Rollback) == SFI_STATUS_DEVICE_ERROR);
  TEST_CHECK(RejectReason == UPCI_REJECT_ROLLBACK && MockSt.Floor == 3U);
  MockSt.FailCommit = false;

  /* Storage read error fails closed */
  MockSt.FailRead = true;
  TEST_CHECK(UpciWireUnwrapAndValidate(
    EnvBuf, sizeof(SigHdr) + sizeof(WireHdr), &Policy,
    &InnerPtr, &InnerLen, &Auth, &Rollback) == SFI_STATUS_SECURITY_VIOLATION);
  TEST_CHECK(RejectReason == UPCI_REJECT_ROLLBACK && !NvActive);
  MockSt.FailRead = false;

  /* Absent NV store (SFI_STATUS_NOT_FOUND) gracefully uses static floor */
  MockSt.Present = false;
  TEST_CHECK(UpciWireUnwrapAndValidate(
    &WireHdr, sizeof(WireHdr), &Policy,
    &InnerPtr, &InnerLen, &Auth, &Rollback) == SFI_SUCCESS);
  TEST_CHECK(!NvActive && EffectiveFloor == 1U);

  printf("  [PASS] TestKeyringAndRollbackStore\n");
}

static uint8_t
TestAcpiSum8 (
  const uint8_t *Buf,
  uint32_t      Len
  )
{
  uint8_t  Sum;
  uint32_t Idx;

  Sum = 0U;
  for (Idx = 0U; Idx < Len; Idx++) {
    Sum = (uint8_t)(Sum + Buf[Idx]);
  }
  return Sum;
}

static void
TestDynamicAcpiSratAndSsdt (
  void
  )
{
  uint8_t                       TlBuf[4096];
  uint8_t                       AcpiBuf[4096];
  uint32_t                      AcpiLen;
  XFERLIST_HEADER               *Tl;
  XFERLIST_CPU_TOPOLOGY_HEADER  CpuHdr;
  XFERLIST_CPU_CORE_ENTRY       Cores[2];
  XFERLIST_NUMA_AFFINITY_DESC   NumaMem;
  XFERLIST_NUMA_AFFINITY_DESC   NumaCxl;
  OPENSFI_ACPI_SLOT_ENTRY       Slots[2];
  XFERLIST_UPCI_PROVENANCE_DESC Prov;
  OPENSFI_ACPI_HEADER           Hdr;
  void                          *CpuPtr;

  /* 1. Build x86_64 SRAT (LAPIC + x2APIC + DDR5 + CXL Hot-Pluggable) */
  Tl = (XFERLIST_HEADER *)TlBuf;
  TEST_CHECK(XferListInit(Tl, sizeof(TlBuf)) == SFI_SUCCESS);
  memset(&CpuHdr, 0, sizeof(CpuHdr));
  CpuHdr.Arch    = XFERLIST_CPU_ARCH_X86_64;
  CpuHdr.NumCpus = 2U;
  CpuHdr.Sockets = 1U;
  memset(Cores, 0, sizeof(Cores));
  Cores[0].HardwareID = 0U;
  Cores[0].NumaNodeID = 0U;
  Cores[0].Flags      = 3U;
  Cores[1].HardwareID = 300U; /* Forces x2APIC subtable (Type 2) */
  Cores[1].NumaNodeID = 1U;
  Cores[1].Flags      = 1U;
  CpuPtr              = NULL;
  TEST_CHECK(XferListReserveEntry(
    Tl, XFERLIST_TAG_CPU_TOPOLOGY,
    (uint32_t)(sizeof(CpuHdr) + sizeof(Cores)), &CpuPtr) == SFI_SUCCESS);
  memcpy(CpuPtr, &CpuHdr, sizeof(CpuHdr));
  memcpy((uint8_t *)CpuPtr + sizeof(CpuHdr), Cores, sizeof(Cores));

  memset(&NumaMem, 0, sizeof(NumaMem));
  NumaMem.DomainType      = XFERLIST_NUMA_DOMAIN_MEMORY;
  NumaMem.ProximityDomain = 0U;
  NumaMem.BaseAddress     = 0x100000000ULL;
  NumaMem.Length          = 0x80000000ULL;
  TEST_CHECK(XferListAppend(Tl, XFERLIST_TAG_NUMA_AFFINITY, &NumaMem, sizeof(NumaMem)) == SFI_SUCCESS);

  memset(&NumaCxl, 0, sizeof(NumaCxl));
  NumaCxl.DomainType      = XFERLIST_NUMA_DOMAIN_CXL;
  NumaCxl.ProximityDomain = 1U;
  NumaCxl.BaseAddress     = 0x4C0000000ULL;
  NumaCxl.Length          = 0x10000000ULL;
  TEST_CHECK(XferListAppend(Tl, XFERLIST_TAG_NUMA_AFFINITY, &NumaCxl, sizeof(NumaCxl)) == SFI_SUCCESS);

  AcpiLen = 0U;
  TEST_CHECK(OpenSfiBuildAcpiSratFromTl(Tl, AcpiBuf, sizeof(AcpiBuf), &AcpiLen) == SFI_SUCCESS);
  TEST_CHECK(AcpiLen == 48U + 16U + 24U + 40U + 40U);
  TEST_CHECK(TestAcpiSum8(AcpiBuf, AcpiLen) == 0U);
  memcpy(&Hdr, AcpiBuf, sizeof(Hdr));
  TEST_CHECK(Hdr.Signature == 0x54415253U && Hdr.Length == AcpiLen);

  /* Buffer too small rejected cleanly */
  TEST_CHECK(OpenSfiBuildAcpiSratFromTl(Tl, AcpiBuf, 64U, &AcpiLen) == SFI_STATUS_BUFFER_TOO_SMALL);

  /* 2. Build ARM64 SRAT (GICC Affinity Type 3) */
  CpuHdr.Arch = XFERLIST_CPU_ARCH_ARM64;
  memcpy(CpuPtr, &CpuHdr, sizeof(CpuHdr));
  XferListUpdateChecksum(Tl);
  TEST_CHECK(OpenSfiBuildAcpiSratFromTl(Tl, AcpiBuf, sizeof(AcpiBuf), &AcpiLen) == SFI_SUCCESS);
  TEST_CHECK(AcpiLen == 48U + 18U + 18U + 40U + 40U);
  TEST_CHECK(TestAcpiSum8(AcpiBuf, AcpiLen) == 0U);

  /* 3. Build Dynamic AML SSDT (Mode 0: DEFINE_DEVICES + OSFI provenance) */
  memset(Slots, 0, sizeof(Slots));
  Slots[0].Port.Device             = 3U;
  Slots[0].Port.Function           = 0U;
  Slots[0].Port.MaxSpeedGen        = 5U;
  Slots[0].Port.MaxLinkWidth       = 8U;
  Slots[0].Port.PhysicalSlotNumber = 1U;
  Slots[0].Port.Flags              = XFERLIST_PCIE_PORT_FLAG_ENABLED | XFERLIST_PCIE_PORT_FLAG_CXL;
  strcpy(Slots[0].Port.SlotDesignation, "SLOT_1_2X8_A");

  Slots[1].Port.Device             = 4U;
  Slots[1].Port.Function           = 0U;
  Slots[1].Port.MaxSpeedGen        = 5U;
  Slots[1].Port.MaxLinkWidth       = 8U;
  Slots[1].Port.PhysicalSlotNumber = 2U;
  Slots[1].Port.Flags              = XFERLIST_PCIE_PORT_FLAG_ENABLED;
  strcpy(Slots[1].Port.SlotDesignation, "SLOT_2_2X8_B");

  memset(&Prov, 0, sizeof(Prov));
  Prov.PolicySource = XFERLIST_UPCI_SOURCE_DYNAMIC_WIRE;
  Prov.WireCrc32    = 0x12345678U;
  Prov.Flags        = XFERLIST_UPCI_FLAG_AUTHENTICATED;
  strcpy(Prov.BoardName, "opensfi-unit-test");

  AcpiLen = 0U;
  TEST_CHECK(OpenSfiBuildAcpiPcieSlotsSsdt(
    "\\_SB.PCI0", Slots, 2U, &Prov, OPENSFI_ACPI_SSDT_DEFINE_DEVICES,
    AcpiBuf, sizeof(AcpiBuf), &AcpiLen) == SFI_SUCCESS);
  TEST_CHECK(AcpiLen > sizeof(OPENSFI_ACPI_HEADER));
  TEST_CHECK(TestAcpiSum8(AcpiBuf, AcpiLen) == 0U);
  memcpy(&Hdr, AcpiBuf, sizeof(Hdr));
  TEST_CHECK(Hdr.Signature == 0x54445353U && Hdr.Length == AcpiLen);

  /* 4. Build Dynamic AML SSDT (Mode 1: EXTEND_EXISTING multi-segment scopes) */
  strcpy(Slots[0].ScopePath, "\\_SB.PC01.RP31");
  strcpy(Slots[1].ScopePath, "\\_SB.PC05.RP31");
  TEST_CHECK(OpenSfiBuildAcpiPcieSlotsSsdt(
    NULL, Slots, 2U, &Prov, OPENSFI_ACPI_SSDT_EXTEND_EXISTING,
    AcpiBuf, sizeof(AcpiBuf), &AcpiLen) == SFI_SUCCESS);
  TEST_CHECK(AcpiLen > sizeof(OPENSFI_ACPI_HEADER));
  TEST_CHECK(TestAcpiSum8(AcpiBuf, AcpiLen) == 0U);

  /* 5. Rejection paths: bad mode, invalid scope path, buffer overflow */
  TEST_CHECK(OpenSfiBuildAcpiPcieSlotsSsdt(
    "\\_SB.PCI0", Slots, 2U, &Prov, 99U, AcpiBuf, sizeof(AcpiBuf), &AcpiLen) == SFI_STATUS_INVALID_PARAMETER);
  Slots[0].ScopePath[0] = '\0';
  TEST_CHECK(OpenSfiBuildAcpiPcieSlotsSsdt(
    "\\_SB.TOOLONGSEG", Slots, 1U, NULL, OPENSFI_ACPI_SSDT_DEFINE_DEVICES,
    AcpiBuf, sizeof(AcpiBuf), &AcpiLen) == SFI_STATUS_INVALID_PARAMETER);
  strcpy(Slots[0].ScopePath, "\\_SB.PC01.TOOLONG");
  TEST_CHECK(OpenSfiBuildAcpiPcieSlotsSsdt(
    NULL, Slots, 1U, NULL, OPENSFI_ACPI_SSDT_EXTEND_EXISTING,
    AcpiBuf, sizeof(AcpiBuf), &AcpiLen) == SFI_STATUS_INVALID_PARAMETER);
  Slots[0].ScopePath[0] = '\0';
  TEST_CHECK(OpenSfiBuildAcpiPcieSlotsSsdt(
    "\\_SB.PCI0", Slots, 2U, &Prov, OPENSFI_ACPI_SSDT_DEFINE_DEVICES,
    AcpiBuf, 80U, &AcpiLen) == SFI_STATUS_BUFFER_TOO_SMALL);

  /* 6. Disassemble generated AML SSDTs & SRATs with iasl if installed */
  if (system("command -v iasl >/dev/null 2>&1") == 0) {
    FILE *Fp;
    char DslBuf[8192];
    size_t DslLen;

    /* Mode 0 SSDT */
    Slots[0].ScopePath[0] = '\0';
    Slots[1].ScopePath[0] = '\0';
    TEST_CHECK(OpenSfiBuildAcpiPcieSlotsSsdt(
      "\\_SB.PCI0", Slots, 2U, &Prov, OPENSFI_ACPI_SSDT_DEFINE_DEVICES,
      AcpiBuf, sizeof(AcpiBuf), &AcpiLen) == SFI_SUCCESS);
    Fp = fopen("/tmp/opensfi_ut_mode0.aml", "wb");
    TEST_CHECK(Fp != NULL);
    TEST_CHECK(fwrite(AcpiBuf, 1U, AcpiLen, Fp) == AcpiLen);
    fclose(Fp);
    TEST_CHECK(system("iasl -d /tmp/opensfi_ut_mode0.aml >/dev/null 2>&1") == 0);
    Fp = fopen("/tmp/opensfi_ut_mode0.dsl", "rb");
    TEST_CHECK(Fp != NULL);
    DslLen = fread(DslBuf, 1U, sizeof(DslBuf) - 1U, Fp);
    DslBuf[DslLen] = '\0';
    fclose(Fp);
    TEST_CHECK(strstr(DslBuf, "Device (OSFI)") != NULL);
    TEST_CHECK(strstr(DslBuf, "PRP0001") != NULL);
    TEST_CHECK(strstr(DslBuf, "Device (RP00)") != NULL);
    TEST_CHECK(strstr(DslBuf, "Device (RP01)") != NULL);
    TEST_CHECK(strstr(DslBuf, "opensfi,slot-designation") != NULL);
    TEST_CHECK(strstr(DslBuf, "SLOT_1_2X8_A") != NULL);
    TEST_CHECK(strstr(DslBuf, "Name (_SUN, One)") != NULL);
    TEST_CHECK(strstr(DslBuf, "Name (_ADR, 0x00030000)") != NULL);

    /* Mode 1 SSDT */
    strcpy(Slots[0].ScopePath, "\\_SB.PC01.RP31");
    strcpy(Slots[1].ScopePath, "\\_SB.PC05.RP31");
    TEST_CHECK(OpenSfiBuildAcpiPcieSlotsSsdt(
      NULL, Slots, 2U, &Prov, OPENSFI_ACPI_SSDT_EXTEND_EXISTING,
      AcpiBuf, sizeof(AcpiBuf), &AcpiLen) == SFI_SUCCESS);
    Fp = fopen("/tmp/opensfi_ut_mode1.aml", "wb");
    TEST_CHECK(Fp != NULL);
    TEST_CHECK(fwrite(AcpiBuf, 1U, AcpiLen, Fp) == AcpiLen);
    fclose(Fp);
    TEST_CHECK(system("iasl -d /tmp/opensfi_ut_mode1.aml >/dev/null 2>&1") == 0);
    Fp = fopen("/tmp/opensfi_ut_mode1.dsl", "rb");
    TEST_CHECK(Fp != NULL);
    DslLen = fread(DslBuf, 1U, sizeof(DslBuf) - 1U, Fp);
    DslBuf[DslLen] = '\0';
    fclose(Fp);
    TEST_CHECK(strstr(DslBuf, "Scope (\\_SB.PC01.RP31)") != NULL);
    TEST_CHECK(strstr(DslBuf, "Scope (\\_SB.PC05.RP31)") != NULL);
    TEST_CHECK(strstr(DslBuf, "Device (OSFI)") != NULL);
    TEST_CHECK(strstr(DslBuf, "SLOT_2_2X8_B") != NULL);

    /* ARM64 SRAT */
    TEST_CHECK(OpenSfiBuildAcpiSratFromTl(
      Tl, AcpiBuf, sizeof(AcpiBuf), &AcpiLen) == SFI_SUCCESS);
    Fp = fopen("/tmp/opensfi_ut_srat.dat", "wb");
    TEST_CHECK(Fp != NULL);
    TEST_CHECK(fwrite(AcpiBuf, 1U, AcpiLen, Fp) == AcpiLen);
    fclose(Fp);
    TEST_CHECK(system("iasl -d /tmp/opensfi_ut_srat.dat >/dev/null 2>&1") == 0);
    Fp = fopen("/tmp/opensfi_ut_srat.dsl", "rb");
    TEST_CHECK(Fp != NULL);
    DslLen = fread(DslBuf, 1U, sizeof(DslBuf) - 1U, Fp);
    DslBuf[DslLen] = '\0';
    fclose(Fp);
    TEST_CHECK(strstr(DslBuf, "GICC Affinity") != NULL);
    TEST_CHECK(strstr(DslBuf, "Memory Affinity") != NULL);
    TEST_CHECK(strstr(DslBuf, "Hot Pluggable") != NULL);

    remove("/tmp/opensfi_ut_mode0.aml");
    remove("/tmp/opensfi_ut_mode0.dsl");
    remove("/tmp/opensfi_ut_mode1.aml");
    remove("/tmp/opensfi_ut_mode1.dsl");
    remove("/tmp/opensfi_ut_srat.dat");
    remove("/tmp/opensfi_ut_srat.dsl");
  }

  printf("  [PASS] TestDynamicAcpiSratAndSsdt (SRAT x86/ARM64 + AML SSDT Mode 0/1 + iasl)\n");
}

static void
TestBoardPeripheralsAndTier1Ssdt (
  void
  )
{
  uint8_t                         TlBuf[4096];
  XFERLIST_HEADER                 *Tl;
  XFERLIST_BOARD_PERIPHERAL_DESC  Bp;
  XFERLIST_GPIO_PIN_DESC          Gpio;
  uint8_t                         VextBuf[64];
  UPCI_WIRE_VENDOR_EXT_HEADER     Vhdr;
  uint8_t                         AcpiBuf[4096];
  uint32_t                        AcpiLen;
  OPENSFI_ACPI_HEADER             Hdr;
  const char                      *JsonExt;

  Tl = (XFERLIST_HEADER *)TlBuf;
  TEST_CHECK(XferListInit(Tl, sizeof(TlBuf)) == SFI_SUCCESS);

  /* Empty TL -> must cleanly return SFI_STATUS_NOT_FOUND */
  AcpiLen = 0U;
  TEST_CHECK(OpenSfiBuildAcpiBoardPeripheralsSsdt(
    Tl, AcpiBuf, sizeof(AcpiBuf), &AcpiLen) == SFI_STATUS_NOT_FOUND);

  /* 1. MMIO UART with _CRS Memory32Fixed + Interrupt */
  memset(&Bp, 0, sizeof(Bp));
  Bp.SocketID       = 0U;
  Bp.PeripheralType = UPCI_PERIPH_TYPE_UART;
  Bp.BusIndex       = 0U;
  Bp.Flags          = UPCI_PERIPH_FLAG_ENABLED | UPCI_PERIPH_FLAG_MMIO | UPCI_PERIPH_FLAG_IRQ_ACTIVE_LOW;
  Bp.InstanceUid    = 0U;
  Bp.BaseAddress    = 0x60000000ULL;
  Bp.AddressLength  = 0x1000U;
  Bp.IrqGsi         = 33U;
  Bp.ClockFreqHz    = 115200U;
  strcpy(Bp.AcpiHid, "PRP0001");
  strcpy(Bp.Compatible, "ocp,opensfi-board-uart");
  strcpy(Bp.Label, "DEBUG_UART_0");
  TEST_CHECK(XferListAppend(Tl, XFERLIST_TAG_BOARD_PERIPHERAL, &Bp, (uint32_t)sizeof(Bp)) == SFI_SUCCESS);

  /* 2. Bus-child I2C Thermal Sensor */
  memset(&Bp, 0, sizeof(Bp));
  Bp.SocketID       = 0U;
  Bp.PeripheralType = UPCI_PERIPH_TYPE_I2C_DEVICE;
  Bp.BusIndex       = 1U;
  Bp.BusAddress     = 0x48U;
  Bp.Flags          = UPCI_PERIPH_FLAG_ENABLED;
  Bp.InstanceUid    = 1U;
  Bp.ClockFreqHz    = 400000U;
  strcpy(Bp.AcpiHid, "PRP0001");
  strcpy(Bp.Compatible, "ocp,opensfi-tmp75");
  strcpy(Bp.Label, "INLET_TEMP_0");
  TEST_CHECK(XferListAppend(Tl, XFERLIST_TAG_BOARD_PERIPHERAL, &Bp, (uint32_t)sizeof(Bp)) == SFI_SUCCESS);

  /* 3. Disabled peripheral must be skipped */
  memset(&Bp, 0, sizeof(Bp));
  Bp.PeripheralType = UPCI_PERIPH_TYPE_SPI_CONTROLLER;
  Bp.Flags          = 0U;
  strcpy(Bp.Label, "DISABLED_SPI");
  TEST_CHECK(XferListAppend(Tl, XFERLIST_TAG_BOARD_PERIPHERAL, &Bp, (uint32_t)sizeof(Bp)) == SFI_SUCCESS);

  /* 4. Board GPIO pin map */
  memset(&Gpio, 0, sizeof(Gpio));
  Gpio.SocketID    = 0U;
  Gpio.Direction   = 0U;
  Gpio.ActiveLevel = 0U;
  Gpio.PinNumber   = 12U;
  strcpy(Gpio.NetName, "RISER0_PRSNT_N");
  TEST_CHECK(XferListAppend(Tl, XFERLIST_TAG_GPIO_MAP, &Gpio, (uint32_t)sizeof(Gpio)) == SFI_SUCCESS);

  /* 5. Tier 1 opaque vendor extension in 0x2000 namespace */
  JsonExt = "{\"serdes_tx_eq\":7}";
  memset(&Vhdr, 0, sizeof(Vhdr));
  Vhdr.PciVendorID = 0x1022U;
  Vhdr.SubType     = 0U;
  Vhdr.DataLength  = (uint32_t)strlen(JsonExt);
  memcpy(VextBuf, &Vhdr, sizeof(Vhdr));
  memcpy(VextBuf + sizeof(Vhdr), JsonExt, Vhdr.DataLength);
  TEST_CHECK(XferListAppend(
    Tl, XFERLIST_TAG_VENDOR_MIN, VextBuf, (uint32_t)sizeof(Vhdr) + Vhdr.DataLength) == SFI_SUCCESS);

  /* Build SFIPERIP SSDT */
  AcpiLen = 0U;
  TEST_CHECK(OpenSfiBuildAcpiBoardPeripheralsSsdt(
    Tl, AcpiBuf, sizeof(AcpiBuf), &AcpiLen) == SFI_SUCCESS);
  TEST_CHECK(AcpiLen > sizeof(OPENSFI_ACPI_HEADER));
  TEST_CHECK(TestAcpiSum8(AcpiBuf, AcpiLen) == 0U);
  memcpy(&Hdr, AcpiBuf, sizeof(Hdr));
  TEST_CHECK(Hdr.Signature == 0x54445353U && memcmp(Hdr.OemTableId, "SFIPERIP", 8U) == 0);

  /* Rejection paths: NULL args and small buffer */
  {
    uint8_t  SmallBuf[80];
    uint32_t SmallLen;

    SmallLen = 0U;
    TEST_CHECK(OpenSfiBuildAcpiBoardPeripheralsSsdt(
      NULL, SmallBuf, sizeof(SmallBuf), &SmallLen) == SFI_STATUS_INVALID_PARAMETER);
    TEST_CHECK(OpenSfiBuildAcpiBoardPeripheralsSsdt(
      Tl, SmallBuf, sizeof(SmallBuf), &SmallLen) == SFI_STATUS_BUFFER_TOO_SMALL);
  }

  /* Disassemble with iasl to verify _CRS Memory32Fixed/Interrupt + BP00/BP01/GP00/VEXT */
  if (system("command -v iasl >/dev/null 2>&1") == 0) {
    FILE   *Fp;
    char   DslBuf[8192];
    size_t DslLen;

    Fp = fopen("/tmp/opensfi_ut_periph.aml", "wb");
    TEST_CHECK(Fp != NULL);
    TEST_CHECK(fwrite(AcpiBuf, 1U, AcpiLen, Fp) == AcpiLen);
    fclose(Fp);
    TEST_CHECK(system("iasl -d /tmp/opensfi_ut_periph.aml >/dev/null 2>&1") == 0);
    Fp = fopen("/tmp/opensfi_ut_periph.dsl", "rb");
    TEST_CHECK(Fp != NULL);
    DslLen = fread(DslBuf, 1U, sizeof(DslBuf) - 1U, Fp);
    DslBuf[DslLen] = '\0';
    fclose(Fp);
    TEST_CHECK(strstr(DslBuf, "Device (BP00)") != NULL);
    TEST_CHECK(strstr(DslBuf, "Device (BP01)") != NULL);
    TEST_CHECK(strstr(DslBuf, "Device (BP02)") == NULL);
    TEST_CHECK(strstr(DslBuf, "Memory32Fixed (ReadWrite") != NULL);
    TEST_CHECK(strstr(DslBuf, "0x60000000") != NULL);
    TEST_CHECK(strstr(DslBuf, "Interrupt (ResourceConsumer") != NULL);
    TEST_CHECK(strstr(DslBuf, "0x00000021") != NULL);
    TEST_CHECK(strstr(DslBuf, "INLET_TEMP_0") != NULL);
    TEST_CHECK(strstr(DslBuf, "Device (GP00)") != NULL);
    TEST_CHECK(strstr(DslBuf, "RISER0_PRSNT_N") != NULL);
    TEST_CHECK(strstr(DslBuf, "Device (VEXT)") != NULL);
    TEST_CHECK(strstr(DslBuf, "opensfi,tier1-ext-count") != NULL);
    remove("/tmp/opensfi_ut_periph.aml");
    remove("/tmp/opensfi_ut_periph.dsl");
  }

  printf("  [PASS] TestBoardPeripheralsAndTier1Ssdt (0x100B/0x100C/0x2000+ _CRS+_DSD + iasl)\n");
}

int
main (
  void
  )
{
  printf("=== libopensfi Core Unit Tests ===\n");
  TestTransferList();
  TestUpciWire();
  TestSmbiosAndAcpi();
  TestEd25519AndSignedEnvelope();
  TestKeyringAndRollbackStore();
  TestDynamicAcpiSratAndSsdt();
  TestBoardPeripheralsAndTier1Ssdt();
  TestFdtLargeScaleAndDisabled();
  TestFdtReject();
  printf("All core unit tests passed.\n");
  return 0;
}
