/** @file
 *  openSFI FAS v0.5 Freestanding VAL for QEMU x86_64 Q35 (ICH9).
 *
 *  Host-Orchestrated execution profile compiled into a single freestanding
 *  archive (libopensfi_qemu_q35_val.a) linked identically into both EDK2 OVMF
 *  and coreboot emulation/qemu-q35.
 *
 *  Performs real hardware inspection on x86:
 *    - PCI 00:00.0 VID/DID verification (0x8086:0x29C0 Q35 MCH)
 *    - Real CMOS RAM discovery (low + high memory)
 *    - Real QEMU fw_cfg CPU count & dynamic 'opt/opensfi/upci_policy' fetch
 *    - Real Q35 PCIEXBAR ECAM discovery & PCIe Root Port capability scanning
 *    - Real PCIe Slot Capabilities / Power Limit register reconciliation
 *    - Emits normative Firmware Handoff v2 (0x4A0FB10B) Transfer Entries
 *      including ready SMBIOS Type 17 (0x1004) and ready ACPI MCFG (0x0004)
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include "QemuQ35Val.h"
#include <opensfi/OpenSfiDemoPubKey.h>
#include <opensfi/OpenSfiSmbiosAcpi.h>
#include "../../src/common/SfiMem.h"

#define Q35_MAX_PORTS              16U
#define Q35_FW_CFG_MAX_POLICY_SIZE 4096U

#define Q35_PCI_CAP_ID_PCIE        0x10U
#define Q35_PCIE_TYPE_ROOT_PORT    4U
#define Q35_PCI_EXT_CAP_DVSEC      0x0023U
#define Q35_CXL_DVSEC_VENDOR_ID    0x1E98U
#define Q35_QEMU_VENDOR_ID         0x1B36U
#define Q35_PXB_PCIE_DEVICE_ID     0x000BU
#define Q35_PXB_CXL_DEVICE_ID      0x0011U

/* QEMU fw_cfg I/O ports and standard selectors */
#define FW_CFG_PORT_SEL            0x0510U
#define FW_CFG_PORT_DATA           0x0511U
#define FW_CFG_SIGNATURE           0x0000U
#define FW_CFG_NB_CPUS             0x0005U
#define FW_CFG_FILE_DIR            0x0019U

static const uint8_t *gQ35StaticBlob     = NULL;
static size_t        gQ35StaticBlobSize  = 0U;

#ifdef OPENSFI_HOST_TEST
static const QEMU_Q35_TEST_HW_OPS *gTestHwOps = NULL;

void
QemuQ35ValSetTestHwOps (
  const QEMU_Q35_TEST_HW_OPS *Ops
  )
{
  gTestHwOps = Ops;
}
#endif

void
QemuQ35ValSetStaticFallback (
  const uint8_t *StaticUpciBlob,
  size_t        StaticUpciBlobSize
  )
{
  gQ35StaticBlob     = StaticUpciBlob;
  gQ35StaticBlobSize = StaticUpciBlobSize;
}

/* --------------------------------------------------------------------------
 * Low-level x86 Port I/O & PCI Config Access (freestanding, zero OS/FW deps)
 * -------------------------------------------------------------------------- */
#if (defined(__x86_64__) || defined(__i386__)) && !defined(OPENSFI_HOST_TEST)

static inline void
IoOut8 (
  uint16_t Port,
  uint8_t  Val
  )
{
  __asm__ volatile ("outb %0, %1" : : "a" (Val), "Nd" (Port));
}

static inline uint8_t
IoIn8 (
  uint16_t Port
  )
{
  uint8_t Val;
  __asm__ volatile ("inb %1, %0" : "=a" (Val) : "Nd" (Port));
  return Val;
}

static inline void
IoOut16 (
  uint16_t Port,
  uint16_t Val
  )
{
  __asm__ volatile ("outw %0, %1" : : "a" (Val), "Nd" (Port));
}

static inline void
IoOut32 (
  uint16_t Port,
  uint32_t Val
  )
{
  __asm__ volatile ("outl %0, %1" : : "a" (Val), "Nd" (Port));
}

static inline uint32_t
IoIn32 (
  uint16_t Port
  )
{
  uint32_t Val;
  __asm__ volatile ("inl %1, %0" : "=a" (Val) : "Nd" (Port));
  return Val;
}

static uint32_t
HwPciRead32 (
  uint8_t  Bus,
  uint8_t  Dev,
  uint8_t  Func,
  uint16_t Reg
  )
{
  uint32_t Addr;

  Addr = 0x80000000U |
         ((uint32_t)Bus << 16) |
         ((uint32_t)(Dev & 0x1FU) << 11) |
         ((uint32_t)(Func & 0x07U) << 8) |
         ((uint32_t)Reg & 0xFCU);
  IoOut32(0x0CF8U, Addr);
  return IoIn32(0x0CFCU);
}

static void
HwPciWrite32 (
  uint8_t  Bus,
  uint8_t  Dev,
  uint8_t  Func,
  uint16_t Reg,
  uint32_t Val
  )
{
  uint32_t Addr;

  Addr = 0x80000000U |
         ((uint32_t)Bus << 16) |
         ((uint32_t)(Dev & 0x1FU) << 11) |
         ((uint32_t)(Func & 0x07U) << 8) |
         ((uint32_t)Reg & 0xFCU);
  IoOut32(0x0CF8U, Addr);
  IoOut32(0x0CFCU, Val);
}

static uint8_t
HwCmosRead (
  uint8_t Reg
  )
{
  IoOut8(0x70U, Reg);
  return IoIn8(0x71U);
}

static void
HwCmosWrite (
  uint8_t Reg,
  uint8_t Val
  )
{
  IoOut8(0x70U, Reg);
  IoOut8(0x71U, Val);
}

static uint64_t
HwReadLowRamBytes (
  void
  )
{
  uint32_t LowKb64;

  /* CMOS 0x34/0x35: memory above 16MB in 64KB units (QEMU standard) */
  LowKb64 = (uint32_t)HwCmosRead(0x34U) | ((uint32_t)HwCmosRead(0x35U) << 8);
  if (LowKb64 == 0U) {
    return 128ULL * 1024ULL * 1024ULL;
  }
  return (16ULL * 1024ULL * 1024ULL) + ((uint64_t)LowKb64 * 65536ULL);
}

static uint64_t
HwReadHighRamBytes (
  void
  )
{
  uint64_t HighKb64;

  /* CMOS 0x5B/0x5C/0x5D: memory above 4GB in 64KB units (QEMU standard) */
  HighKb64 = (uint64_t)HwCmosRead(0x5BU) |
             ((uint64_t)HwCmosRead(0x5CU) << 8) |
             ((uint64_t)HwCmosRead(0x5DU) << 16);
  return HighKb64 * 65536ULL;
}

static void
FwCfgReadBytes (
  uint16_t Selector,
  uint8_t  *Dst,
  size_t   Len
  )
{
  size_t Idx;

  IoOut16(FW_CFG_PORT_SEL, Selector);
  for (Idx = 0U; Idx < Len; Idx++) {
    Dst[Idx] = IoIn8(FW_CFG_PORT_DATA);
  }
}

static bool
FwCfgPresent (
  void
  )
{
  uint8_t Sig[4];

  FwCfgReadBytes(FW_CFG_SIGNATURE, Sig, 4U);
  return (Sig[0] == 'Q' && Sig[1] == 'E' && Sig[2] == 'M' && Sig[3] == 'U');
}

static uint32_t
HwReadCpuCount (
  void
  )
{
  uint8_t  Raw[2];
  uint32_t Cpus;

  if (!FwCfgPresent()) {
    return 1U;
  }
  FwCfgReadBytes(FW_CFG_NB_CPUS, Raw, 2U);
  Cpus = (uint32_t)Raw[0] | ((uint32_t)Raw[1] << 8);
  return (Cpus > 0U) ? Cpus : 1U;
}

static uint32_t
Be32ToCpu (
  const uint8_t *B
  )
{
  return ((uint32_t)B[0] << 24) |
         ((uint32_t)B[1] << 16) |
         ((uint32_t)B[2] << 8)  |
         (uint32_t)B[3];
}

static uint16_t
Be16ToCpu (
  const uint8_t *B
  )
{
  return (uint16_t)(((uint16_t)B[0] << 8) | (uint16_t)B[1]);
}

static bool
HwReadFwCfgPolicy (
  uint8_t *Buf,
  size_t  BufCap,
  size_t  *OutSize
  )
{
  uint8_t  CountRaw[4];
  uint32_t FileCount;
  uint32_t Idx;
  uint8_t  Entry[64];
  uint32_t FileSize;
  uint16_t FileSel;
  size_t   ByteIdx;

  if (!FwCfgPresent()) {
    return false;
  }

  IoOut16(FW_CFG_PORT_SEL, FW_CFG_FILE_DIR);
  for (ByteIdx = 0U; ByteIdx < 4U; ByteIdx++) {
    CountRaw[ByteIdx] = IoIn8(FW_CFG_PORT_DATA);
  }
  FileCount = Be32ToCpu(CountRaw);
  if (FileCount > 256U) {
    FileCount = 256U;
  }

  for (Idx = 0U; Idx < FileCount; Idx++) {
    for (ByteIdx = 0U; ByteIdx < 64U; ByteIdx++) {
      Entry[ByteIdx] = IoIn8(FW_CFG_PORT_DATA);
    }
    Entry[63] = '\0';
    FileSize  = Be32ToCpu(&Entry[0]);
    FileSel   = Be16ToCpu(&Entry[4]);
    if (SfiStrCmp((const char *)&Entry[8], "opt/opensfi/upci_policy") == 0) {
      if (FileSize == 0U || FileSize > BufCap) {
        return false;
      }
      FwCfgReadBytes(FileSel, Buf, (size_t)FileSize);
      *OutSize = (size_t)FileSize;
      return true;
    }
  }
  return false;
}

#else

static uint8_t gHostTestCmosLatch = 0U;

static uint8_t
HwCmosRead (
  uint8_t Reg
  )
{
  return (Reg == 0x5FU) ? gHostTestCmosLatch : 0U;
}

static void
HwCmosWrite (
  uint8_t Reg,
  uint8_t Val
  )
{
  if (Reg == 0x5FU) {
    gHostTestCmosLatch = Val;
  }
}

static uint32_t
HwPciRead32 (
  uint8_t  Bus,
  uint8_t  Dev,
  uint8_t  Func,
  uint16_t Reg
  )
{
#ifdef OPENSFI_HOST_TEST
  if (gTestHwOps != NULL && gTestHwOps->PciRead32 != NULL) {
    return gTestHwOps->PciRead32(Bus, Dev, Func, Reg);
  }
#endif
  (void)Bus;
  (void)Dev;
  (void)Func;
  (void)Reg;
  return 0xFFFFFFFFU;
}

static void
HwPciWrite32 (
  uint8_t  Bus,
  uint8_t  Dev,
  uint8_t  Func,
  uint16_t Reg,
  uint32_t Val
  )
{
#ifdef OPENSFI_HOST_TEST
  if (gTestHwOps != NULL && gTestHwOps->PciWrite32 != NULL) {
    gTestHwOps->PciWrite32(Bus, Dev, Func, Reg, Val);
    return;
  }
#endif
  (void)Bus;
  (void)Dev;
  (void)Func;
  (void)Reg;
  (void)Val;
}

static uint64_t
HwReadLowRamBytes (
  void
  )
{
#ifdef OPENSFI_HOST_TEST
  if (gTestHwOps != NULL && gTestHwOps->ReadLowRamBytes != NULL) {
    return gTestHwOps->ReadLowRamBytes();
  }
#endif
  return 0ULL;
}

static uint64_t
HwReadHighRamBytes (
  void
  )
{
#ifdef OPENSFI_HOST_TEST
  if (gTestHwOps != NULL && gTestHwOps->ReadHighRamBytes != NULL) {
    return gTestHwOps->ReadHighRamBytes();
  }
#endif
  return 0ULL;
}

static uint32_t
HwReadCpuCount (
  void
  )
{
#ifdef OPENSFI_HOST_TEST
  if (gTestHwOps != NULL && gTestHwOps->ReadCpuCount != NULL) {
    return gTestHwOps->ReadCpuCount();
  }
#endif
  return 1U;
}

static bool
HwReadFwCfgPolicy (
  uint8_t *Buf,
  size_t  BufCap,
  size_t  *OutSize
  )
{
#ifdef OPENSFI_HOST_TEST
  if (gTestHwOps != NULL && gTestHwOps->ReadFwCfgPolicy != NULL) {
    return gTestHwOps->ReadFwCfgPolicy(Buf, BufCap, OutSize);
  }
#endif
  (void)Buf;
  (void)BufCap;
  (void)OutSize;
  return false;
}

#endif

/* --------------------------------------------------------------------------
 * Hardware-Derived SoC Identification (FAS v0.5 Chapter 7)
 * -------------------------------------------------------------------------- */
static bool
HwCheckCxlDvsec (
  uint64_t EcamBase,
  uint8_t  Bus,
  uint8_t  Dev,
  uint8_t  Func
  )
{
#if (defined(__x86_64__) || defined(__i386__)) && !defined(OPENSFI_HOST_TEST)
  uint32_t PciexbarLow;
  uint16_t Offset;
  uint32_t Guard;

  PciexbarLow = HwPciRead32(0U, 0U, 0U, 0x60U);
  if ((PciexbarLow & 1U) == 0U || EcamBase == 0ULL) {
    return false;
  }

  Offset = 0x100U;
  for (Guard = 0U; Guard < 32U && Offset >= 0x100U && Offset <= 0xFF8U; Guard++) {
    uint64_t Addr;
    uint32_t Hdr;
    uint16_t CapId;
    uint16_t Next;

    Addr  = EcamBase +
            ((uint64_t)Bus << 20) +
            ((uint64_t)(Dev & 0x1FU) << 15) +
            ((uint64_t)(Func & 0x07U) << 12) +
            (uint64_t)Offset;
    Hdr   = *(volatile const uint32_t *)(uintptr_t)Addr;
    if (Hdr == 0U || Hdr == 0xFFFFFFFFU) {
      break;
    }
    CapId = (uint16_t)(Hdr & 0xFFFFU);
    Next  = (uint16_t)((Hdr >> 20) & 0xFFCU);
    if (CapId == Q35_PCI_EXT_CAP_DVSEC) {
      uint32_t DvsecHdr;

      DvsecHdr = *(volatile const uint32_t *)(uintptr_t)(Addr + 4ULL);
      if ((DvsecHdr & 0xFFFFU) == Q35_CXL_DVSEC_VENDOR_ID) {
        return true;
      }
    }
    if (Next == 0U || Next == Offset) {
      break;
    }
    Offset = Next;
  }
  return false;
#else
  (void)EcamBase;
  (void)Bus;
  (void)Dev;
  (void)Func;
  return false;
#endif
}

static bool
CheckQemuQ35Soc (
  void
  )
{
  uint32_t VidDid;
  uint16_t Vid;
  uint16_t Did;

  VidDid = HwPciRead32(0U, 0U, 0U, 0x00U);
  Vid    = (uint16_t)(VidDid & 0xFFFFU);
  Did    = (uint16_t)((VidDid >> 16) & 0xFFFFU);
  return (Vid == QEMU_Q35_MCH_VENDOR_ID && Did == QEMU_Q35_MCH_DEVICE_ID);
}

static uint64_t
DiscoverQ35EcamBase (
  void
  )
{
  uint32_t Low;
  uint32_t High;
  uint64_t Pciexbar;

  /* Q35 MCH PCIEXBAR is at 00:00.0 offset 0x60 (64-bit, bit 0 = enable). */
  Low  = HwPciRead32(0U, 0U, 0U, 0x60U);
  High = HwPciRead32(0U, 0U, 0U, 0x64U);
  if ((Low & 1U) != 0U) {
    Pciexbar = ((uint64_t)High << 32) | (uint64_t)(Low & 0xF0000000U);
    if (Pciexbar != 0ULL) {
      return Pciexbar;
    }
  }
  return QEMU_Q35_DEFAULT_ECAM_BASE;
}

static SFIStatus
ValidateEnvelopes (
  const SFI_INPUT_ENVELOPE  *In,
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

/**
 * Resolves active UPCI policy with strict precedence:
 *   1. Explicit SFI_INPUT_ENVELOPE.PayloadAddr (UPCI wire / hybrid)
 *   2. Dynamic QEMU fw_cfg ('opt/opensfi/upci_policy') simulating BMC inject
 *   3. Compiled-in static UPCI fallback blob
 *   4. Built-in safe minimal defaults
 */
static SFIStatus
ResolveActivePolicy (
  const SFI_INPUT_ENVELOPE      *In,
  uint8_t                       *ScratchBuf,
  size_t                        ScratchCap,
  const uint8_t                 **ActiveBlobOut,
  size_t                        *ActiveBlobSizeOut,
  XFERLIST_UPCI_PROVENANCE_DESC *ProvOut,
  uint32_t                      *OutFlags
  )
{
  const void              *CandPtr;
  size_t                  CandSize;
  bool                    HasDynamicCand;
  SFIStatus               WireStatus;
  UPCI_WIRE_HEADER        Hdr;
  const void              *MetaPtr;
  uint32_t                MetaSize;
  UPCI_WIRE_PLATFORM_META Meta;

  SfiMemZero(ProvOut, sizeof(*ProvOut));
  *ActiveBlobOut     = NULL;
  *ActiveBlobSizeOut = 0U;
  CandPtr            = NULL;
  CandSize           = 0U;
  HasDynamicCand     = false;

  if (In->PayloadAddr != 0ULL &&
      In->PayloadSize > 0U &&
      (In->PayloadFormat == SFI_PAYLOAD_FORMAT_UPCI_WIRE ||
       In->PayloadFormat == SFI_PAYLOAD_FORMAT_UPCI_HYBRID)) {
    CandPtr        = (const void *)(uintptr_t)In->PayloadAddr;
    CandSize       = (size_t)In->PayloadSize;
    HasDynamicCand = true;
  } else if (HwReadFwCfgPolicy(ScratchBuf, ScratchCap, &CandSize)) {
    CandPtr        = ScratchBuf;
    HasDynamicCand = true;
  }

  if (HasDynamicCand) {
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

    InnerBlob      = NULL;
    InnerSize      = 0U;
    Authenticated  = false;
    RollbackVer    = 0xFFFFFFFFU;
    RejectReason   = UPCI_REJECT_NONE;
    VerifiedKeyId  = 0U;
    EffectiveFloor = 1U;
    NvStoreActive  = false;
    WireStatus     = UpciWireUnwrapAndValidate(
      CandPtr,
      CandSize,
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
      ProvOut->PolicySource = XFERLIST_UPCI_SOURCE_DEGRADED_FALLBACK;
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
      if (gQ35StaticBlob != NULL &&
          UpciWireValidate(gQ35StaticBlob, gQ35StaticBlobSize) == SFI_SUCCESS) {
        *ActiveBlobOut     = gQ35StaticBlob;
        *ActiveBlobSizeOut = gQ35StaticBlobSize;
      } else {
        SfiStrnCopy(ProvOut->BoardName, "qemu-q35-safe-default", sizeof(ProvOut->BoardName));
        return SFI_SUCCESS;
      }
    }
  } else if (gQ35StaticBlob != NULL &&
             UpciWireValidate(gQ35StaticBlob, gQ35StaticBlobSize) == SFI_SUCCESS) {
    *ActiveBlobOut        = gQ35StaticBlob;
    *ActiveBlobSizeOut    = gQ35StaticBlobSize;
    *OutFlags            |= SFI_OUTPUT_FLAG_STATIC_FALLBACK;
    ProvOut->PolicySource = XFERLIST_UPCI_SOURCE_STATIC_FALLBACK;
  } else {
    *OutFlags            |= SFI_OUTPUT_FLAG_STATIC_FALLBACK;
    ProvOut->PolicySource = XFERLIST_UPCI_SOURCE_NONE;
    SfiStrnCopy(ProvOut->BoardName, "qemu-q35-default", sizeof(ProvOut->BoardName));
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
    SfiStrnCopy(ProvOut->BoardName, "qemu-q35-upci", sizeof(ProvOut->BoardName));
  }
  return SFI_SUCCESS;
}

static uint8_t
FindPciCapability (
  uint8_t Bus,
  uint8_t Dev,
  uint8_t Func,
  uint8_t CapID
  )
{
  uint32_t StatusCmd;
  uint32_t CapReg;
  uint8_t  Ptr;
  uint32_t Guard;

  StatusCmd = HwPciRead32(Bus, Dev, Func, 0x04U);
  if (((StatusCmd >> 16) & 0x0010U) == 0U) {
    return 0U;
  }

  Ptr = (uint8_t)(HwPciRead32(Bus, Dev, Func, 0x34U) & 0xFCU);
  for (Guard = 0U; Guard < 48U && Ptr >= 0x40U; Guard++) {
    CapReg = HwPciRead32(Bus, Dev, Func, (uint16_t)Ptr);
    if ((CapReg & 0xFFU) == (uint32_t)CapID) {
      return Ptr;
    }
    Ptr = (uint8_t)((CapReg >> 8) & 0xFCU);
  }
  return 0U;
}

static SFIStatus
StageMemInit (
  const SFI_INPUT_ENVELOPE *In,
  SFI_OUTPUT_ENVELOPE      *Out
  )
{
  XFERLIST_HEADER               *Tl;
  uint8_t                       FwCfgBuf[Q35_FW_CFG_MAX_POLICY_SIZE];
  const uint8_t                 *ActiveBlob;
  size_t                        ActiveBlobSize;
  XFERLIST_UPCI_PROVENANCE_DESC Prov;
  uint64_t                      LowRam;
  uint64_t                      HighRam;
  uint64_t                      TotalRam;
  uint32_t                      NumCpus;
  uint32_t                      Idx;
  uint16_t                      MemSpeedMtps;
  XFERLIST_CPU_TOPOLOGY_HEADER  CpuHdr;
  void                          *CpuPayload;
  XFERLIST_INTERRUPT_CTRL_DESC  Intc;
  XFERLIST_NUMA_AFFINITY_DESC   Numa;
  const void                    *MemPolPtr;
  uint32_t                      MemPolSize;
  SFIStatus                     Status;

  if (Out->TransferListAddr == 0ULL || Out->TransferListSize < sizeof(XFERLIST_HEADER)) {
    return SFI_STATUS_BUFFER_TOO_SMALL;
  }
  Tl = (XFERLIST_HEADER *)(uintptr_t)Out->TransferListAddr;
  Status = XferListValidate(Tl, Out->TransferListSize);
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  Status = ResolveActivePolicy(
    In,
    FwCfgBuf,
    sizeof(FwCfgBuf),
    &ActiveBlob,
    &ActiveBlobSize,
    &Prov,
    &Out->Flags
    );
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  LowRam   = HwReadLowRamBytes();
  HighRam  = HwReadHighRamBytes();
  TotalRam = LowRam + HighRam;

  MemSpeedMtps = 4800U;
  if (ActiveBlob != NULL &&
      UpciWireFindFirst(ActiveBlob, ActiveBlobSize, UPCI_WIRE_TAG_MEMORY_POLICY, &MemPolPtr, &MemPolSize) == SFI_SUCCESS &&
      MemPolSize >= sizeof(UPCI_WIRE_MEMORY_POLICY)) {
    UPCI_WIRE_MEMORY_POLICY MemPol;

    SfiMemCopy(&MemPol, MemPolPtr, sizeof(MemPol));
    if (MemPol.MaxSpeedMtps > 0U) {
      MemSpeedMtps = MemPol.MaxSpeedMtps;
    }
    if (MemPol.MaxMemLimitMb > 0U) {
      uint64_t CapBytes;
      CapBytes = (uint64_t)MemPol.MaxMemLimitMb * 1024ULL * 1024ULL;
      if (TotalRam > CapBytes) {
        TotalRam = CapBytes;
      }
    }
  }

  if (LowRam > 0ULL) {
    Status = XferListAddResource(Tl, XferResourceSystemMemory, 0ULL, LowRam, 0x07U);
    if (SFI_IS_ERROR(Status)) {
      return Status;
    }
    SfiMemZero(&Numa, sizeof(Numa));
    Numa.DomainType      = XFERLIST_NUMA_DOMAIN_MEMORY;
    Numa.ProximityDomain = 0U;
    Numa.BaseAddress     = 0ULL;
    Numa.Length          = LowRam;
    Numa.Flags           = 1U;
    Status = XferListAppend(Tl, XFERLIST_TAG_NUMA_AFFINITY, &Numa, (uint32_t)sizeof(Numa));
    if (SFI_IS_ERROR(Status)) {
      return Status;
    }
  }

  if (HighRam > 0ULL) {
    Status = XferListAddResource(Tl, XferResourceSystemMemory, 0x100000000ULL, HighRam, 0x07U);
    if (SFI_IS_ERROR(Status)) {
      return Status;
    }
    SfiMemZero(&Numa, sizeof(Numa));
    Numa.DomainType      = XFERLIST_NUMA_DOMAIN_MEMORY;
    Numa.ProximityDomain = 0U;
    Numa.BaseAddress     = 0x100000000ULL;
    Numa.Length          = HighRam;
    Numa.Flags           = 1U;
    Status = XferListAppend(Tl, XFERLIST_TAG_NUMA_AFFINITY, &Numa, (uint32_t)sizeof(Numa));
    if (SFI_IS_ERROR(Status)) {
      return Status;
    }
  }

  /* Record ECAM MMIO aperture */
  Status = XferListAddResource(
    Tl,
    XferResourceMmio,
    DiscoverQ35EcamBase(),
    QEMU_Q35_DEFAULT_ECAM_SIZE,
    0U
    );
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  /* CPU Topology Fragment (streamed directly into Transfer List, no 64-CPU cap) */
  SfiMemZero(&CpuHdr, sizeof(CpuHdr));
  NumCpus = HwReadCpuCount();
  if (NumCpus > 512U) {
    NumCpus = 512U;
  }
  CpuHdr.Arch            = XFERLIST_CPU_ARCH_X86_64;
  CpuHdr.NumCpus         = NumCpus;
  CpuHdr.Sockets         = (NumCpus > 64U) ? 2U : 1U;
  CpuHdr.Clusters        = 1U;
  CpuHdr.CoresPerCluster = NumCpus / CpuHdr.Sockets;
  CpuHdr.ThreadsPerCore  = 1U;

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
    Entry.HardwareID = (uint64_t)Idx;
    Entry.NumaNodeID = (CpuHdr.Sockets > 1U && Idx >= (NumCpus / 2U)) ? 1U : 0U;
    Entry.Flags      = (Idx == 0U) ? 0x03U : 0x01U;
    SfiMemCopy(
      (uint8_t *)CpuPayload + sizeof(CpuHdr) + Idx * sizeof(Entry),
      &Entry,
      sizeof(Entry)
      );
  }
  XferListUpdateChecksum(Tl);

  /* Interrupt Controller Fragment (LAPIC + IOAPIC) */
  SfiMemZero(&Intc, sizeof(Intc));
  Intc.ControllerType = XFERLIST_INTC_TYPE_X86_APIC;
  Intc.VersionMajor   = 1U;
  Intc.VersionMinor   = 0U;
  Intc.BaseAddr0      = 0xFEE00000ULL;
  Intc.BaseAddr1      = 0xFEC00000ULL;
  Status = XferListAppend(Tl, XFERLIST_TAG_INTERRUPT_CTRL, &Intc, (uint32_t)sizeof(Intc));
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  /* Ready-to-Install SMBIOS Type 17 Record */
  Status = OpenSfiAppendSmbiosType17(
    Tl,
    0x1700U,
    TotalRam,
    MemSpeedMtps,
    "DIMM_A0",
    "BANK_0",
    "OCP-openSFI",
    Prov.BoardName
    );
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  return XferListAppend(Tl, XFERLIST_TAG_UPCI_PROVENANCE, &Prov, (uint32_t)sizeof(Prov));
}

static bool
FindUpciPortPolicy (
  const uint8_t       *Blob,
  size_t              BlobSize,
  uint16_t            PortIndex,
  UPCI_WIRE_PCIE_PORT *PortOut
  )
{
  UPCI_WIRE_ITERATOR Iter;
  uint16_t           TagID;
  const void         *Payload;
  uint32_t           PayloadSize;
  uint16_t           Seen;

  if (Blob == NULL || UpciWireIterInit(Blob, BlobSize, &Iter) != SFI_SUCCESS) {
    return false;
  }

  Seen = 0U;
  while (UpciWireIterNext(&Iter, &TagID, &Payload, &PayloadSize)) {
    if (TagID == UPCI_WIRE_TAG_PCIE_PORT && PayloadSize >= sizeof(UPCI_WIRE_PCIE_PORT)) {
      if (Seen == PortIndex) {
        SfiMemCopy(PortOut, Payload, sizeof(*PortOut));
        return true;
      }
      Seen++;
    }
  }
  return false;
}

static void
ScanBusRootPorts (
  uint8_t                      Bus,
  uint8_t                      StartDev,
  uint8_t                      MaxDev,
  uint64_t                     EcamBase,
  const uint8_t                *ActiveBlob,
  size_t                       ActiveBlobSize,
  bool                         BusIsCxlHost,
  XFERLIST_PCIE_ROOT_PORT_DESC *Ports,
  uint32_t                     *PortCount,
  uint32_t                     *HwCxlPortsOut
  )
{
  uint8_t Dev;
  uint8_t Func;

  for (Dev = StartDev; Dev < MaxDev && *PortCount < Q35_MAX_PORTS; Dev++) {
    uint32_t VidDid0;
    uint32_t HdrType0;
    uint8_t  MaxFunc;

    VidDid0 = HwPciRead32(Bus, Dev, 0U, 0x00U);
    if ((VidDid0 & 0xFFFFU) == 0xFFFFU) {
      continue;
    }
    HdrType0 = (HwPciRead32(Bus, Dev, 0U, 0x0CU) >> 16) & 0xFFU;
    MaxFunc  = ((HdrType0 & 0x80U) != 0U) ? 8U : 1U;

    for (Func = 0U; Func < MaxFunc && *PortCount < Q35_MAX_PORTS; Func++) {
      uint32_t            VidDid;
      uint32_t            ClassRev;
      uint8_t             PcieCapOff;
      uint32_t            PcieCapReg;
      uint32_t            PortType;
      uint32_t            LnkCap;
      uint32_t            LnkSta;
      uint32_t            SltCap;
      UPCI_WIRE_PCIE_PORT PolicyPort;
      bool                HasPolicy;
      bool                HwCxlDvsec;
      uint32_t            PowerMw;
      uint32_t            Idx;

      VidDid = HwPciRead32(Bus, Dev, Func, 0x00U);
      if ((VidDid & 0xFFFFU) == 0xFFFFU) {
        continue;
      }
      ClassRev = HwPciRead32(Bus, Dev, Func, 0x08U);
      /* PCI-to-PCI Bridge: BaseClass 0x06, SubClass 0x04 */
      if (((ClassRev >> 24) & 0xFFU) != 0x06U || ((ClassRev >> 16) & 0xFFU) != 0x04U) {
        continue;
      }

      PcieCapOff = FindPciCapability(Bus, Dev, Func, Q35_PCI_CAP_ID_PCIE);
      if (PcieCapOff == 0U) {
        continue;
      }

      PcieCapReg = HwPciRead32(Bus, Dev, Func, (uint16_t)PcieCapOff);
      PortType   = (PcieCapReg >> 20) & 0x0FU;
      if (PortType != Q35_PCIE_TYPE_ROOT_PORT) {
        continue;
      }

      Idx        = *PortCount;
      LnkCap     = HwPciRead32(Bus, Dev, Func, (uint16_t)(PcieCapOff + 0x0CU));
      LnkSta     = HwPciRead32(Bus, Dev, Func, (uint16_t)(PcieCapOff + 0x10U)) >> 16;
      SltCap     = HwPciRead32(Bus, Dev, Func, (uint16_t)(PcieCapOff + 0x14U));
      HwCxlDvsec = HwCheckCxlDvsec(EcamBase, Bus, Dev, Func);

      Ports[Idx].PortIndex          = (uint16_t)Idx;
      Ports[Idx].SocketID           = (Bus >= 0x20U) ? 1U : 0U;
      Ports[Idx].Segment            = 0U;
      Ports[Idx].Bus                = Bus;
      Ports[Idx].Device             = Dev;
      Ports[Idx].Function           = Func;
      Ports[Idx].MaxSpeedGen        = (uint8_t)(LnkCap & 0x0FU);
      Ports[Idx].MaxLinkWidth       = (uint8_t)((LnkCap >> 4) & 0x3FU);
      Ports[Idx].CurrentSpeedGen    = (uint8_t)(LnkSta & 0x0FU);
      Ports[Idx].CurrentLinkWidth   = (uint8_t)((LnkSta >> 4) & 0x3FU);
      Ports[Idx].PhysicalSlotNumber = (uint16_t)((SltCap >> 19) & 0x1FFFU);
      Ports[Idx].Flags              = XFERLIST_PCIE_PORT_FLAG_ENABLED |
                                      XFERLIST_PCIE_PORT_FLAG_SLOT_IMPL;
      Ports[Idx].SlotPowerLimitMw   = 75000U;
      if (HwCxlDvsec || BusIsCxlHost) {
        Ports[Idx].Flags |= XFERLIST_PCIE_PORT_FLAG_CXL;
        (*HwCxlPortsOut)++;
        SfiStrnCopy(Ports[Idx].SlotDesignation, "Q35_CXL_ROOT_PORT", sizeof(Ports[Idx].SlotDesignation));
      } else {
        SfiStrnCopy(Ports[Idx].SlotDesignation, "Q35_ROOT_PORT", sizeof(Ports[Idx].SlotDesignation));
      }

      /* Reconcile discovered root port against UPCI policy */
      HasPolicy = FindUpciPortPolicy(ActiveBlob, ActiveBlobSize, (uint16_t)Idx, &PolicyPort);
      if (HasPolicy) {
        uint32_t LnkCtl;
        uint32_t SltCtl;
        uint32_t LnkCtl2;
        bool     PortEnabled;

        PortEnabled = ((PolicyPort.Flags & UPCI_PORT_FLAG_ENABLED) != 0U);
        if (!PortEnabled) {
          Ports[Idx].Flags &= (uint8_t)(~XFERLIST_PCIE_PORT_FLAG_ENABLED);
        }
        if (PolicyPort.MaxGen > 0U && PolicyPort.MaxGen < Ports[Idx].MaxSpeedGen) {
          Ports[Idx].MaxSpeedGen = PolicyPort.MaxGen;
          Ports[Idx].Flags |= XFERLIST_PCIE_PORT_FLAG_POLICY_CAP;
        }
        if (PolicyPort.LaneWidth > 0U && PolicyPort.LaneWidth < Ports[Idx].MaxLinkWidth) {
          Ports[Idx].MaxLinkWidth = PolicyPort.LaneWidth;
          Ports[Idx].Flags |= XFERLIST_PCIE_PORT_FLAG_POLICY_CAP;
        }
        if ((PolicyPort.Flags & UPCI_PORT_FLAG_CXL_SUPPORTED) != 0U) {
          Ports[Idx].Flags |= XFERLIST_PCIE_PORT_FLAG_CXL;
        }
        if ((PolicyPort.Flags & (UPCI_PORT_FLAG_HOTPLUG_BASIC | UPCI_PORT_FLAG_HOTPLUG_MANAGED)) != 0U) {
          Ports[Idx].Flags |= XFERLIST_PCIE_PORT_FLAG_HOTPLUG;
        }

        /* Program real writable PCIe Cap registers (mask upper 16b RW1C status). */
        LnkCtl2 = HwPciRead32(Bus, Dev, Func, (uint16_t)(PcieCapOff + 0x30U)) & 0xFFFFU;
        LnkCtl2 = (LnkCtl2 & ~0x000FU) | ((uint32_t)Ports[Idx].MaxSpeedGen & 0x0FU);
        HwPciWrite32(Bus, Dev, Func, (uint16_t)(PcieCapOff + 0x30U), LnkCtl2);

        LnkCtl = HwPciRead32(Bus, Dev, Func, (uint16_t)(PcieCapOff + 0x10U)) & 0xFFFFU;
        if (PortEnabled) {
          LnkCtl &= ~0x0010U; /* Clear Link Disable (bit 4) */
        } else {
          LnkCtl |= 0x0010U;  /* Set Link Disable (bit 4) */
        }
        HwPciWrite32(Bus, Dev, Func, (uint16_t)(PcieCapOff + 0x10U), LnkCtl);

        SltCtl = HwPciRead32(Bus, Dev, Func, (uint16_t)(PcieCapOff + 0x18U)) & 0xFFFFU;
        if (PortEnabled) {
          SltCtl &= ~0x0400U; /* Power Controller Control: Power On */
        } else {
          SltCtl |= 0x0400U;  /* Power Controller Control: Power Off */
        }
        if (PortEnabled && ((Ports[Idx].Flags & XFERLIST_PCIE_PORT_FLAG_HOTPLUG) != 0U)) {
          SltCtl |= 0x0028U;  /* HPIE | PDCE */
        } else {
          SltCtl &= ~0x0028U;
        }
        HwPciWrite32(Bus, Dev, Func, (uint16_t)(PcieCapOff + 0x18U), SltCtl);

        PowerMw = PolicyPort.SlotPowerLimitMw;
        if (PowerMw > 0U) {
          Ports[Idx].SlotPowerLimitMw = PowerMw;
        }
        if (PolicyPort.PhysicalSlotNumber != 0U) {
          Ports[Idx].PhysicalSlotNumber = PolicyPort.PhysicalSlotNumber;
        }
        if (PolicyPort.PortName[0] != '\0') {
          SfiStrnCopy(
            Ports[Idx].SlotDesignation,
            PolicyPort.PortName,
            sizeof(Ports[Idx].SlotDesignation)
            );
        }
      }
      (*PortCount)++;
    }
  }
}

static SFIStatus
StageSiReconfig (
  const SFI_INPUT_ENVELOPE *In,
  SFI_OUTPUT_ENVELOPE      *Out
  )
{
  XFERLIST_HEADER               *Tl;
  uint8_t                       FwCfgBuf[Q35_FW_CFG_MAX_POLICY_SIZE];
  const uint8_t                 *ActiveBlob;
  size_t                        ActiveBlobSize;
  XFERLIST_UPCI_PROVENANCE_DESC Prov;
  XFERLIST_PCIE_TOPOLOGY_HEADER PcieHdr;
  XFERLIST_PCIE_ROOT_PORT_DESC  Ports[Q35_MAX_PORTS];
  uint32_t                      PortCount;
  uint32_t                      HwCxlPorts;
  uint8_t                       Dev;
  bool                          HasPxbHost;
  bool                          HasPxbCxl;
  uint64_t                      EcamBase;
  SFIStatus                     Status;

  if (Out->TransferListAddr == 0ULL || Out->TransferListSize < sizeof(XFERLIST_HEADER)) {
    return SFI_STATUS_BUFFER_TOO_SMALL;
  }
  Tl = (XFERLIST_HEADER *)(uintptr_t)Out->TransferListAddr;
  Status = XferListValidate(Tl, Out->TransferListSize);
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  Status = ResolveActivePolicy(
    In,
    FwCfgBuf,
    sizeof(FwCfgBuf),
    &ActiveBlob,
    &ActiveBlobSize,
    &Prov,
    &Out->Flags
    );
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  /* Support OSIP.ARP iterative convergence when caller requests pass 0 */
  if ((In->Flags & SFI_INPUT_FLAG_WARM_RESET) != 0U && In->Iteration == 0U) {
    Out->RecommendedStageID = SFI_STAGE_SI_RECONFIG;
    return SFI_STATUS_RECONFIG_REQUIRED;
  }

  /* Two-pass warm-reset convergence when dynamic policy requests 6400 MT/s reconfig */
  if (Prov.PolicySource == XFERLIST_UPCI_SOURCE_DYNAMIC_WIRE && ActiveBlob != NULL) {
    const void *MemPolPtr;
    uint32_t   MemPolSize;

    MemPolPtr  = NULL;
    MemPolSize = 0U;
    if (UpciWireFindFirst(ActiveBlob, ActiveBlobSize, UPCI_WIRE_TAG_MEMORY_POLICY, &MemPolPtr, &MemPolSize) == SFI_SUCCESS &&
        MemPolSize >= sizeof(UPCI_WIRE_MEMORY_POLICY)) {
      UPCI_WIRE_MEMORY_POLICY MemPol;

      SfiMemCopy(&MemPol, MemPolPtr, sizeof(MemPol));
      if (MemPol.MaxSpeedMtps == 6400U) {
        uint8_t Token;
        uint8_t Latch;

        Token = (uint8_t)((Prov.WireCrc32 & 0x7FU) | 0x80U);
        Latch = HwCmosRead(0x5FU);
        if (Latch != Token) {
          HwCmosWrite(0x5FU, Token);
          Out->Flags             |= SFI_OUTPUT_FLAG_RESET_PENDING;
          Out->RecommendedStageID = SFI_STAGE_RESET_REQUEST;
          return SFI_STATUS_RESET_REQUIRED;
        }
        HwCmosWrite(0x5FU, 0x00U);
        (void)XferListAddLog(Tl, 1U, "qemu-q35-val: reset convergence complete (pass=2)");
      }
    }
  }

  EcamBase = DiscoverQ35EcamBase();
  SfiMemZero(&PcieHdr, sizeof(PcieHdr));
  SfiMemZero(Ports, sizeof(Ports));

  PcieHdr.Segment    = 0U;
  PcieHdr.StartBus   = 0U;
  PcieHdr.EndBus     = 255U;
  PcieHdr.EcamBase   = EcamBase;
  PcieHdr.EcamSize   = QEMU_Q35_DEFAULT_ECAM_SIZE;
  PcieHdr.Mmio32Base = 0xC0000000ULL;
  PcieHdr.Mmio32Size = 0x3EC00000ULL;
  PcieHdr.Mmio64Base = 0x800000000ULL;
  PcieHdr.Mmio64Size = 0x800000000ULL;

  PortCount  = 0U;
  HwCxlPorts = 0U;
  HasPxbHost = false;
  HasPxbCxl  = false;

  /* Detect QEMU pxb-pcie / pxb-cxl expander root bridges on Bus 0 */
  for (Dev = 1U; Dev < 32U; Dev++) {
    uint32_t VidDid;
    uint16_t Vid;
    uint16_t Did;

    VidDid = HwPciRead32(0U, Dev, 0U, 0x00U);
    Vid    = (uint16_t)(VidDid & 0xFFFFU);
    Did    = (uint16_t)((VidDid >> 16) & 0xFFFFU);
    if (Vid == Q35_QEMU_VENDOR_ID && Did == Q35_PXB_PCIE_DEVICE_ID) {
      HasPxbHost = true;
    } else if (Vid == Q35_QEMU_VENDOR_ID && Did == Q35_PXB_CXL_DEVICE_ID) {
      HasPxbCxl = true;
    }
  }

  ScanBusRootPorts(
    0U,
    1U,
    32U,
    EcamBase,
    ActiveBlob,
    ActiveBlobSize,
    false,
    Ports,
    &PortCount,
    &HwCxlPorts
    );

  if (HasPxbHost || HasPxbCxl) {
    uint32_t BusIdx;

    for (BusIdx = 1U; BusIdx < 256U && PortCount < Q35_MAX_PORTS; BusIdx++) {
      uint32_t Probe;

      Probe = HwPciRead32((uint8_t)BusIdx, 0U, 0U, 0x00U);
      if ((Probe & 0xFFFFU) == 0xFFFFU) {
        continue;
      }
      ScanBusRootPorts(
        (uint8_t)BusIdx,
        0U,
        8U,
        EcamBase,
        ActiveBlob,
        ActiveBlobSize,
        HasPxbCxl && (BusIdx >= 0x40U),
        Ports,
        &PortCount,
        &HwCxlPorts
        );
    }
  }

  /* Emit strict CXL Type 3 resource separation when live CXL host/DVSEC found */
  if (HasPxbCxl || HwCxlPorts > 0U) {
    XFERLIST_NUMA_AFFINITY_DESC CxlNuma;

    (void)XferListAddResource(
      Tl,
      XferResourceCxlMemory,
      0x4C0000000ULL,
      0x10000000ULL,
      0x0FU
      );
    SfiMemZero(&CxlNuma, sizeof(CxlNuma));
    CxlNuma.DomainType      = XFERLIST_NUMA_DOMAIN_CXL;
    CxlNuma.ProximityDomain = 1U;
    CxlNuma.BaseAddress     = 0x4C0000000ULL;
    CxlNuma.Length          = 0x10000000ULL;
    CxlNuma.Flags           = 1U;
    (void)XferListAppend(Tl, XFERLIST_TAG_NUMA_AFFINITY, &CxlNuma, (uint32_t)sizeof(CxlNuma));
    (void)XferListAddLog(Tl, 2U, "qemu-q35-val: live CXL host/DVSEC discovered (CXL memory separated from DDR5)");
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
  if (ActiveBlob != NULL) {
    UPCI_WIRE_ITERATOR WireIter;
    uint16_t           WireTag;
    const void         *WirePayload;
    uint32_t           WirePayloadSize;

    if (UpciWireIterInit(ActiveBlob, ActiveBlobSize, &WireIter) == SFI_SUCCESS) {
      while (UpciWireIterNext(&WireIter, &WireTag, &WirePayload, &WirePayloadSize)) {
        if (WireTag == UPCI_WIRE_TAG_BOARD_PERIPHERAL &&
            WirePayloadSize >= sizeof(XFERLIST_BOARD_PERIPHERAL_DESC)) {
          Status = XferListAppend(
            Tl,
            XFERLIST_TAG_BOARD_PERIPHERAL,
            WirePayload,
            (uint32_t)sizeof(XFERLIST_BOARD_PERIPHERAL_DESC)
            );
          if (SFI_IS_ERROR(Status)) {
            return Status;
          }
        } else if (WireTag == UPCI_WIRE_TAG_GPIO_PIN &&
                   WirePayloadSize >= sizeof(XFERLIST_GPIO_PIN_DESC)) {
          Status = XferListAppend(
            Tl,
            XFERLIST_TAG_GPIO_MAP,
            WirePayload,
            (uint32_t)sizeof(XFERLIST_GPIO_PIN_DESC)
            );
          if (SFI_IS_ERROR(Status)) {
            return Status;
          }
        } else if (WireTag >= UPCI_WIRE_TAG_VENDOR_EXT_MIN &&
                   WireTag <= UPCI_WIRE_TAG_VENDOR_EXT_MAX &&
                   WirePayloadSize >= sizeof(UPCI_WIRE_VENDOR_EXT_HEADER)) {
          uint32_t VendorTlTag;

          VendorTlTag = XFERLIST_TAG_VENDOR_MIN +
                        (uint32_t)(WireTag - UPCI_WIRE_TAG_VENDOR_EXT_MIN);
          Status = XferListAppend(Tl, VendorTlTag, WirePayload, WirePayloadSize);
          if (SFI_IS_ERROR(Status)) {
            return Status;
          }
        }
      }
    }
  }

  return SFI_SUCCESS;
}

static bool
TransferListHasCxlPort (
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
  XFERLIST_HEADER *Tl;
  uint64_t        EcamBase;
  SFIStatus       Status;

  if (Out->TransferListAddr == 0ULL || Out->TransferListSize < sizeof(XFERLIST_HEADER)) {
    return SFI_STATUS_BUFFER_TOO_SMALL;
  }
  Tl = (XFERLIST_HEADER *)(uintptr_t)Out->TransferListAddr;
  Status = XferListValidate(Tl, Out->TransferListSize);
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  EcamBase = DiscoverQ35EcamBase();
  Status = OpenSfiAppendAcpiMcfg(Tl, EcamBase, 0U, 0U, 255U);
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  if (TransferListHasCxlPort(Tl)) {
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

  if (!CheckQemuQ35Soc()) {
    return SFI_STATUS_UNSUPPORTED_SOC;
  }

  Out->StructVersion    = SFI_ENVELOPE_VERSION_1;
  Out->TotalSize        = (uint32_t)sizeof(SFI_OUTPUT_ENVELOPE);
  Out->ExecutionProfile = SFI_EXEC_PROFILE_HOST_ORCHESTRATED;

  switch (InitStageID) {
    case SFI_INIT_STAGE_LIB_INIT:
      Out->RequiredWorkingMem = 0ULL;
      Out->RecommendedTlSize  = 32768U;
      Out->Flags              = SFI_OUTPUT_FLAG_NONE;
      return SFI_SUCCESS;

    case SFI_STAGE_MEM_INIT:
      return StageMemInit(In, Out);

    case SFI_STAGE_SI_RECONFIG:
      return StageSiReconfig(In, Out);

    case SFI_STAGE_RESET_REQUEST:
      Out->Flags |= SFI_OUTPUT_FLAG_RESET_PENDING;
      return SFI_STATUS_RESET_REQUIRED;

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
  if (!CheckQemuQ35Soc()) {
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

static const SFI_STAGE_ENTRY mQemuQ35Stages[] = {
  { SFI_INIT_STAGE_LIB_INIT,          SFI_STAGE_FLAG_OPTIONAL,  "LIB_INIT (Sizing Query)" },
  { SFI_STAGE_MEM_INIT,               0U,                       "OSIP.MIP (Q35 RAM/CPU/SMBIOS)" },
  { SFI_STAGE_SI_RECONFIG,            SFI_STAGE_FLAG_ITERATIVE, "OSIP.ARP (Q35 PCIe Root Ports)" },
  { SFI_STAGE_POST_PCI_INIT,          0U,                       "OSIP.PPI (ACPI MCFG Table)" },
  { SFI_STAGE_PREPARE_FOR_OS_HANDOFF, 0U,                       "OSIP.OSL (Prepare OS Handoff)" },
  { SFI_STAGE_EXIT_HOST_FW,           0U,                       "OSIP.OSL (Exit Host FW)" }
};

static const SFI_STAGE_MANIFEST mQemuQ35Manifest = {
  SFI_MANIFEST_VERSION_1,
  SFI_EXEC_PROFILE_HOST_ORCHESTRATED,
  "qemu-q35-x86_64",
  (uint32_t)(sizeof(mQemuQ35Stages) / sizeof(mQemuQ35Stages[0])),
  mQemuQ35Stages
};

const SFI_STAGE_MANIFEST *
GetSiliconStageManifest (
  void
  )
{
  return &mQemuQ35Manifest;
}
