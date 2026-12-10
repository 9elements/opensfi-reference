/** @file
 *  Proposed openSFI v0.6 Extension: Normative Input/Output Envelopes.
 *
 *  Solves FAS v0.5 Chapter 11 / Appendix B vendor-header coupling and output
 *  buffer bounds safety by placing a fixed, universal envelope around:
 *    - Tier 0: Bounded opaque vendor payloads (vendor parameter block / MC blob)
 *    - Tier 1: Hybrid UPCI Wire + vendor_extensions (0x2000-0x2FFF)
 *    - Tier 2: Canonical UPCI Wire format
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#ifndef OPENSFI_ENVELOPE_H_
#define OPENSFI_ENVELOPE_H_

#include <stdint.h>
#include <opensfi/OpenSfiTransferList.h>

#define SFI_ENVELOPE_VERSION_1              0x00010000U

/* Graduated Convergence Payload Formats */
#define SFI_PAYLOAD_FORMAT_NONE             0U
#define SFI_PAYLOAD_FORMAT_VENDOR_OPAQUE    1U /* Tier 0: Raw vendor blob */
#define SFI_PAYLOAD_FORMAT_UPCI_HYBRID      2U /* Tier 1: UPCI + Vendor Ext */
#define SFI_PAYLOAD_FORMAT_UPCI_WIRE        3U /* Tier 2: Canonical UPCI */
#define SFI_PAYLOAD_FORMAT_FDT              4U /* Pre-AP / Co-Proc DTB */

/* Input Envelope Control Flags */
#define SFI_INPUT_FLAG_NONE                 0U
#define SFI_INPUT_FLAG_STRICT_POLICY        (1U << 0) /* Reject bad policy */
#define SFI_INPUT_FLAG_ALLOW_FALLBACK       (1U << 1) /* Allow static fallback */
#define SFI_INPUT_FLAG_WARM_RESET           (1U << 2)
#define SFI_INPUT_FLAG_REQUIRE_SIGNED       (1U << 3) /* Reject unsigned UPCI */

/* Output Envelope Status Flags */
#define SFI_OUTPUT_FLAG_NONE                0U
#define SFI_OUTPUT_FLAG_DYNAMIC_POLICY      (1U << 0)
#define SFI_OUTPUT_FLAG_STATIC_FALLBACK     (1U << 1)
#define SFI_OUTPUT_FLAG_DEGRADED_FALLBACK   (1U << 2)
#define SFI_OUTPUT_FLAG_ZERO_SMC_ACTIVE     (1U << 3)
#define SFI_OUTPUT_FLAG_HARDWARE_LOCKED     (1U << 4)
#define SFI_OUTPUT_FLAG_RESET_PENDING       (1U << 5)

/* PCI-SIG Vendor IDs */
#define SFI_VENDOR_GENERIC                  0x0000U
#define SFI_VENDOR_AMD                      0x1022U
#define SFI_VENDOR_ARM                      0x13B5U
#define SFI_VENDOR_QEMU_VIRT                0x1AF4U
#define SFI_VENDOR_INTEL                    0x8086U

#pragma pack(push, 1)

/**
 * Common Host-to-Silicon Input Envelope.
 * Caller-allocated and caller-owned per FAS v0.5 Section 8.5.
 */
typedef struct {
  uint32_t StructVersion;       /* SFI_ENVELOPE_VERSION_1 */
  uint32_t TotalSize;           /* sizeof(SFI_INPUT_ENVELOPE) */
  uint32_t OutputCapacity;      /* Capacity of caller-allocated SFIOutput */
  uint32_t Flags;               /* SFI_INPUT_FLAG_* */
  uint16_t VendorID;            /* SFI_VENDOR_* */
  uint16_t PayloadFormat;       /* SFI_PAYLOAD_FORMAT_* */
  uint32_t Iteration;           /* Convergence counter for OSIP.ARP */
  uint64_t TempRamBase;         /* CAR / SRAM base (0 if DRAM active) */
  uint64_t TempRamSize;         /* CAR / SRAM available bytes */
  uint64_t WorkingMemBase;      /* Caller-allocated scratchpad base */
  uint64_t WorkingMemSize;      /* Caller-allocated scratchpad size */
  uint64_t PayloadAddr;         /* Physical/linear addr of input policy */
  uint32_t PayloadSize;         /* Size of input policy payload */
  uint32_t Reserved;
  uint64_t RollbackStoreAddr;   /* Optional host UPCI_ROLLBACK_STORE ptr */
} SFI_INPUT_ENVELOPE;

/**
 * Common Silicon-to-Host Output Envelope.
 * Caller-allocated and caller-owned per FAS v0.5 Section 8.5.
 */
typedef struct {
  uint32_t        StructVersion;       /* SFI_ENVELOPE_VERSION_1 */
  uint32_t        TotalSize;           /* sizeof(SFI_OUTPUT_ENVELOPE) */
  uint32_t        Flags;               /* SFI_OUTPUT_FLAG_* */
  uint32_t        RecommendedStageID;  /* Next stage / reset hint */
  uint64_t        RequiredWorkingMem;  /* Populated by LIB_INIT */
  uint32_t        RecommendedTlSize;   /* Populated by LIB_INIT */
  uint32_t        ExecutionProfile;    /* SFI_EXECUTION_PROFILE */
  uint64_t        TransferListAddr;    /* Physical/linear addr of 0x4A0FB10B TL */
  uint32_t        TransferListSize;    /* Allocated capacity of TL buffer */
  uint32_t        Reserved;
} SFI_OUTPUT_ENVELOPE;

#pragma pack(pop)

#endif /* OPENSFI_ENVELOPE_H_ */
