/** @file
 *  32-bit ARM Cortex-M7 (QEMU mps2-an500) Co-Processor openSFI VAL Firmware.
 *
 *  Compiles the exact unmodified freestanding libopensfi C core + Monocypher
 *  Ed25519 verifier onto a 32-bit Cortex-M7 microcontroller, verifies an
 *  Ed25519-signed .upci.sbin staged in SRAM (0x20008000), enforces key
 *  rotation/revocation and fail-closed static fallback, and emits a canonical
 *  Firmware Handoff v2 Transfer List (0x4A0FB10B) in shared RAM (0x20010000)
 *  for 64-bit host firmware handoff.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <opensfi/OpenSfi.h>
#include <opensfi/OpenSfiDemoPubKey.h>
#include <opensfi/OpenSfiTransferList.h>
#include <opensfi/OpenSfiUpciWire.h>
#include "../../src/common/SfiMem.h"

/* ARM MPS2 AN500 CMSDK UART0 registers */
#define CMSDK_UART0_DATA     (*(volatile uint32_t *)0x40004000U)
#define CMSDK_UART0_STATE    (*(volatile uint32_t *)0x40004004U)
#define CMSDK_UART0_CTRL     (*(volatile uint32_t *)0x40004008U)
#define CMSDK_UART0_BAUDDIV  (*(volatile uint32_t *)0x40004010U)

/* ARMv7E-M DWT cycle counter */
#define SCB_DEMCR            (*(volatile uint32_t *)0xE000EDFCU)
#define DWT_CTRL             (*(volatile uint32_t *)0xE0001000U)
#define DWT_CYCCNT           (*(volatile uint32_t *)0xE0001004U)

/* SRAM policy ingress & shared Transfer List output windows */
#define MC_POLICY_SRAM_ADDR  0x20008000U
#define MC_POLICY_MAX_SIZE   0x00004000U /* 16 KiB */
#define MC_TL_OUT_ADDR       0x20010000U
#define MC_TL_OUT_CAP        0x00004000U /* 16 KiB */
#define MC_MAX_PORTS         8U

/* Optional rollback floor override register staged by test harness */
#define MC_RB_FLOOR_SRAM     (*(volatile const uint32_t *)0x20007FFCU)

static void
UartInit (
  void
  )
{
  CMSDK_UART0_BAUDDIV = 16U;
  CMSDK_UART0_CTRL    = 1U; /* TX enable */
}

static void
UartPutc (
  char C
  )
{
  while ((CMSDK_UART0_STATE & 1U) != 0U) {
  }
  CMSDK_UART0_DATA = (uint32_t)(uint8_t)C;
}

static void
UartPuts (
  const char *S
  )
{
  while (*S != '\0') {
    if (*S == '\n') {
      UartPutc('\r');
    }
    UartPutc(*S++);
  }
}

static void
UartPutU32 (
  uint32_t Val
  )
{
  char     Buf[12];
  uint32_t Pos;

  Pos = 0U;
  if (Val == 0U) {
    UartPutc('0');
    return;
  }
  while (Val > 0U && Pos < sizeof(Buf)) {
    Buf[Pos++] = (char)('0' + (Val % 10U));
    Val /= 10U;
  }
  while (Pos > 0U) {
    UartPutc(Buf[--Pos]);
  }
}

static void
UartPutHexByte (
  uint8_t B
  )
{
  static const char Hex[17] = "0123456789abcdef";

  UartPutc(Hex[(B >> 4) & 0x0FU]);
  UartPutc(Hex[B & 0x0FU]);
}

static void
UartPutHex32 (
  uint32_t V
  )
{
  UartPutHexByte((uint8_t)((V >> 24) & 0xFFU));
  UartPutHexByte((uint8_t)((V >> 16) & 0xFFU));
  UartPutHexByte((uint8_t)((V >> 8) & 0xFFU));
  UartPutHexByte((uint8_t)(V & 0xFFU));
}

static const char *
RejectName (
  uint32_t Reason
  )
{
  switch (Reason) {
    case UPCI_REJECT_ROLLBACK:      return "ROLLBACK";
    case UPCI_REJECT_REVOKED_KEY:   return "REVOKED_KEY";
    case UPCI_REJECT_UNKNOWN_KEY:   return "UNKNOWN_KEY";
    case UPCI_REJECT_UNSIGNED:      return "UNSIGNED";
    case UPCI_REJECT_BAD_SIGNATURE: return "BAD_SIG";
    case UPCI_REJECT_MALFORMED:     return "MALFORMED";
    default:                        return "NONE";
  }
}

static void
BuildSafeBaselinePorts (
  XFERLIST_PCIE_ROOT_PORT_DESC *Ports,
  uint32_t                     *PortCountOut
  )
{
  SfiMemZero(Ports, sizeof(XFERLIST_PCIE_ROOT_PORT_DESC));
  Ports[0].PortIndex          = 0U;
  Ports[0].SocketID           = 0U;
  Ports[0].Segment            = 0U;
  Ports[0].Bus                = 0U;
  Ports[0].Device             = 3U;
  Ports[0].Function           = 0U;
  Ports[0].MaxSpeedGen        = 5U;
  Ports[0].MaxLinkWidth       = 16U;
  Ports[0].CurrentSpeedGen    = 5U;
  Ports[0].CurrentLinkWidth   = 16U;
  Ports[0].Flags              = XFERLIST_PCIE_PORT_FLAG_ENABLED |
                                XFERLIST_PCIE_PORT_FLAG_SLOT_IMPL |
                                XFERLIST_PCIE_PORT_FLAG_HOTPLUG;
  Ports[0].SlotPowerLimitMw   = 75000U;
  Ports[0].PhysicalSlotNumber = 1U;
  SfiStrnCopy(Ports[0].SlotDesignation, "OPENSFI_PE0_X16", sizeof(Ports[0].SlotDesignation));
  *PortCountOut = 1U;
}

int
mc_main (
  void
  )
{
  const uint8_t                 *Staged;
  uint32_t                      Magic;
  uint32_t                      RbFloor;
  UPCI_VERIFY_POLICY            VerifyPolicy;
  const uint8_t                 *InnerBlob;
  size_t                        InnerSize;
  bool                          Authenticated;
  uint32_t                      RollbackVer;
  uint32_t                      RejectReason;
  uint32_t                      VerifiedKeyId;
  SFIStatus                     Status;
  uint32_t                      CycStart;
  uint32_t                      CycVerify;
  XFERLIST_HEADER               *Tl;
  XFERLIST_UPCI_PROVENANCE_DESC Prov;
  XFERLIST_PCIE_TOPOLOGY_HEADER PcieHdr;
  XFERLIST_PCIE_ROOT_PORT_DESC  Ports[MC_MAX_PORTS];
  uint32_t                      PortCount;
  uint32_t                      Idx;

  UartInit();
  SCB_DEMCR |= (1U << 24);
  DWT_CYCCNT = 0U;
  DWT_CTRL  |= 1U;

  UartPuts("[MC-M7] openSFI 32-bit Cortex-M7 Co-Processor VAL starting (ptr_bits=32)\n");

  RbFloor = MC_RB_FLOOR_SRAM;
  if (RbFloor == 0U || RbFloor > 1000U) {
    RbFloor = 1U;
  }

  Staged = (const uint8_t *)(uintptr_t)MC_POLICY_SRAM_ADDR;
  SfiMemCopy(&Magic, Staged, sizeof(Magic));

  SfiMemZero(&Prov, sizeof(Prov));
  InnerBlob     = NULL;
  InnerSize     = 0U;
  Authenticated = false;
  RollbackVer   = 0U;
  RejectReason  = UPCI_REJECT_NONE;
  VerifiedKeyId = 0U;
  CycVerify     = 0U;

  if (Magic == UPCI_SIGNED_MAGIC || Magic == UPCI_WIRE_MAGIC) {
    SfiMemZero(&VerifyPolicy, sizeof(VerifyPolicy));
    VerifyPolicy.Ed25519PubKey      = gOpenSfiDemoEd25519PubKey;
    VerifyPolicy.Keyring            = gOpenSfiDemoKeyring;
    VerifyPolicy.KeyringCount       = OPENSFI_DEMO_KEYRING_COUNT;
    VerifyPolicy.MinRollbackVersion = RbFloor;
    VerifyPolicy.RequireSignature   = true;
    VerifyPolicy.RejectReasonOut    = &RejectReason;
    VerifyPolicy.VerifiedKeyIDOut   = &VerifiedKeyId;

    CycStart = DWT_CYCCNT;
    Status   = UpciWireUnwrapAndValidate(
      Staged,
      MC_POLICY_MAX_SIZE,
      &VerifyPolicy,
      &InnerBlob,
      &InnerSize,
      &Authenticated,
      &RollbackVer
      );
    CycVerify = DWT_CYCCNT - CycStart;

    if (Status == SFI_SUCCESS && Authenticated) {
      UPCI_WIRE_HEADER        Hdr;
      const void              *MetaPtr;
      uint32_t                MetaSize;
      UPCI_WIRE_PLATFORM_META Meta;

      SfiMemCopy(&Hdr, InnerBlob, sizeof(Hdr));
      Prov.PolicySource  = XFERLIST_UPCI_SOURCE_DYNAMIC_WIRE;
      Prov.SchemaVersion = Hdr.Version;
      Prov.WireCrc32     = Hdr.Crc32;
      Prov.WireLength    = Hdr.TotalLength;
      Prov.TagCount      = Hdr.TagCount;
      Prov.Flags         = Hdr.Flags |
                           XFERLIST_UPCI_FLAG_AUTHENTICATED |
                           ((VerifiedKeyId & 0xFFU) << XFERLIST_UPCI_KEY_ID_SHIFT) |
                           ((RbFloor & 0xFFU) << XFERLIST_UPCI_RB_FLOOR_SHIFT);
      MetaPtr  = NULL;
      MetaSize = 0U;
      if (UpciWireFindFirst(InnerBlob, InnerSize, UPCI_WIRE_TAG_PLATFORM_META, &MetaPtr, &MetaSize) == SFI_SUCCESS &&
          MetaSize >= sizeof(Meta)) {
        SfiMemCopy(&Meta, MetaPtr, sizeof(Meta));
        SfiStrnCopy(Prov.BoardName, Meta.BoardName, sizeof(Prov.BoardName));
      } else {
        SfiStrnCopy(Prov.BoardName, "mc-m7-dynamic", sizeof(Prov.BoardName));
      }

      UartPuts("[MC-M7] Ed25519=PASS mode=DYNAMIC_WIRE key_id=");
      UartPutU32(VerifiedKeyId);
      UartPuts(" rollback=");
      UartPutU32(RollbackVer);
      UartPuts(" floor=");
      UartPutU32(RbFloor);
      UartPuts(" cycles=");
      UartPutU32(CycVerify);
      UartPuts(" board=");
      UartPuts(Prov.BoardName);
      UartPuts("\n");
    } else {
      InnerBlob         = NULL;
      Prov.PolicySource = XFERLIST_UPCI_SOURCE_DEGRADED_FALLBACK;
      Prov.Flags        = ((RbFloor & 0xFFU) << XFERLIST_UPCI_RB_FLOOR_SHIFT);
      if (RejectReason == UPCI_REJECT_ROLLBACK) {
        Prov.Flags |= XFERLIST_UPCI_FLAG_ROLLBACK_REJECT;
      } else if (RejectReason == UPCI_REJECT_REVOKED_KEY) {
        Prov.Flags |= XFERLIST_UPCI_FLAG_REVOKED_KEY_REJECT;
      } else if (RejectReason == UPCI_REJECT_UNKNOWN_KEY) {
        Prov.Flags |= XFERLIST_UPCI_FLAG_UNKNOWN_KEY_REJECT;
      } else if (RejectReason == UPCI_REJECT_UNSIGNED) {
        Prov.Flags |= XFERLIST_UPCI_FLAG_UNSIGNED_REJECT;
      } else {
        Prov.Flags |= XFERLIST_UPCI_FLAG_BAD_SIG_REJECT;
      }
      SfiStrnCopy(Prov.BoardName, "mc-m7-safe-baseline", sizeof(Prov.BoardName));

      UartPuts("[MC-M7] Ed25519=REJECTED mode=DEGRADED_FALLBACK reject=");
      UartPuts(RejectName(RejectReason));
      UartPuts(" floor=");
      UartPutU32(RbFloor);
      UartPuts(" cycles=");
      UartPutU32(CycVerify);
      UartPuts("\n");
    }
  } else {
    Prov.PolicySource = XFERLIST_UPCI_SOURCE_STATIC_FALLBACK;
    SfiStrnCopy(Prov.BoardName, "mc-m7-safe-baseline", sizeof(Prov.BoardName));
    UartPuts("[MC-M7] No staged policy in SRAM -> mode=STATIC_FALLBACK\n");
  }

  /* Extract active PCIe bifurcation ports or safe compiled-in 1x16 baseline */
  SfiMemZero(Ports, sizeof(Ports));
  PortCount = 0U;
  if (InnerBlob != NULL) {
    UPCI_WIRE_ITERATOR Iter;
    uint16_t           TagID;
    const void         *Payload;
    uint32_t           PayloadSize;

    if (UpciWireIterInit(InnerBlob, InnerSize, &Iter) == SFI_SUCCESS) {
      while (UpciWireIterNext(&Iter, &TagID, &Payload, &PayloadSize)) {
        if (TagID == UPCI_WIRE_TAG_PCIE_PORT &&
            PayloadSize >= sizeof(UPCI_WIRE_PCIE_PORT) &&
            PortCount < MC_MAX_PORTS) {
          UPCI_WIRE_PCIE_PORT Wp;

          SfiMemCopy(&Wp, Payload, sizeof(Wp));
          Ports[PortCount].PortIndex          = (uint16_t)PortCount;
          Ports[PortCount].SocketID           = Wp.SocketID;
          Ports[PortCount].Segment            = 0U;
          Ports[PortCount].Bus                = 0U;
          Ports[PortCount].Device             = (uint8_t)(3U + PortCount);
          Ports[PortCount].Function           = 0U;
          Ports[PortCount].MaxSpeedGen        = (Wp.MaxGen > 0U) ? Wp.MaxGen : 5U;
          Ports[PortCount].MaxLinkWidth       = (Wp.LaneWidth > 0U) ? Wp.LaneWidth : 16U;
          Ports[PortCount].CurrentSpeedGen    = Ports[PortCount].MaxSpeedGen;
          Ports[PortCount].CurrentLinkWidth   = Ports[PortCount].MaxLinkWidth;
          Ports[PortCount].SlotPowerLimitMw   = Wp.SlotPowerLimitMw;
          Ports[PortCount].PhysicalSlotNumber = Wp.PhysicalSlotNumber;
          Ports[PortCount].Flags              = XFERLIST_PCIE_PORT_FLAG_SLOT_IMPL;
          if ((Wp.Flags & UPCI_PORT_FLAG_ENABLED) != 0U) {
            Ports[PortCount].Flags |= XFERLIST_PCIE_PORT_FLAG_ENABLED;
          }
          if ((Wp.Flags & UPCI_PORT_FLAG_CXL_SUPPORTED) != 0U) {
            Ports[PortCount].Flags |= XFERLIST_PCIE_PORT_FLAG_CXL;
          }
          if ((Wp.Flags & (UPCI_PORT_FLAG_HOTPLUG_BASIC | UPCI_PORT_FLAG_HOTPLUG_MANAGED)) != 0U) {
            Ports[PortCount].Flags |= XFERLIST_PCIE_PORT_FLAG_HOTPLUG;
          }
          SfiStrnCopy(Ports[PortCount].SlotDesignation, Wp.PortName, sizeof(Ports[PortCount].SlotDesignation));
          PortCount++;
        }
      }
    }
  }
  if (PortCount == 0U) {
    BuildSafeBaselinePorts(Ports, &PortCount);
  }

  /* Build canonical 0x4A0FB10B v2 Transfer List in shared RAM (0x20010000) */
  Tl = (XFERLIST_HEADER *)(uintptr_t)MC_TL_OUT_ADDR;
  if (XferListInit(Tl, MC_TL_OUT_CAP) != SFI_SUCCESS) {
    UartPuts("[MC-M7] ERROR: XferListInit failed\n");
    return 1;
  }

  (void)XferListAddBootMode(Tl, 0U);
  (void)XferListAddLog(Tl, 0U, "cortex-m7-mc: 32-bit Pre-AP handoff staged");
  (void)XferListAppend(Tl, XFERLIST_TAG_UPCI_PROVENANCE, &Prov, (uint32_t)sizeof(Prov));

  SfiMemZero(&PcieHdr, sizeof(PcieHdr));
  PcieHdr.Segment    = 0U;
  PcieHdr.StartBus   = 0U;
  PcieHdr.EndBus     = 255U;
  PcieHdr.PortCount  = PortCount;
  PcieHdr.EcamBase   = 0xE0000000ULL;
  PcieHdr.EcamSize   = 0x10000000ULL;
  (void)XferListAppendSplit(
    Tl,
    XFERLIST_TAG_PCIE_TOPOLOGY,
    &PcieHdr,
    (uint32_t)sizeof(PcieHdr),
    Ports,
    PortCount * (uint32_t)sizeof(XFERLIST_PCIE_ROOT_PORT_DESC)
    );

  if (XferListValidate(Tl, MC_TL_OUT_CAP) != SFI_SUCCESS) {
    UartPuts("[MC-M7] ERROR: XferListValidate failed\n");
    return 1;
  }

  for (Idx = 0U; Idx < PortCount; Idx++) {
    UartPuts("[MC-M7] BIFUR_PORT idx=");
    UartPutU32(Idx);
    UartPuts(" dev=");
    UartPutU32(Ports[Idx].Device);
    UartPuts(" slot=");
    UartPutU32(Ports[Idx].PhysicalSlotNumber);
    UartPuts(" gen=");
    UartPutU32(Ports[Idx].MaxSpeedGen);
    UartPuts(" width=");
    UartPutU32(Ports[Idx].MaxLinkWidth);
    UartPuts(" en=");
    UartPutU32(((Ports[Idx].Flags & XFERLIST_PCIE_PORT_FLAG_ENABLED) != 0U) ? 1U : 0U);
    UartPuts(" desig=");
    UartPuts(Ports[Idx].SlotDesignation);
    UartPuts("\n");
  }

  UartPuts("[MC-M7] TRANSFER_LIST: sig=0x");
  UartPutHex32(Tl->Signature);
  UartPuts(" ver=");
  UartPutU32(Tl->Version);
  UartPuts(" used=");
  UartPutU32(Tl->UsedSize);
  UartPuts(" csum=0x");
  UartPutHexByte(Tl->Checksum);
  UartPuts(" valid=PASS\n");

  /* Emit exact binary Transfer List hex for 64-bit cross-ABI validation */
  UartPuts("[MC-M7] TL_HEX_BEGIN\n");
  {
    const uint8_t *Raw;

    Raw = (const uint8_t *)Tl;
    for (Idx = 0U; Idx < Tl->UsedSize; Idx++) {
      UartPutHexByte(Raw[Idx]);
      if ((Idx & 31U) == 31U || Idx + 1U == Tl->UsedSize) {
        UartPuts("\n");
      }
    }
  }
  UartPuts("[MC-M7] TL_HEX_END\n");
  return 0;
}
