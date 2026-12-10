/** @file
 *  UPCI v0.2 Canonical Binary Wire Format (UPCI_BLOB).
 *
 *  Zero-allocation, relocatable, CRC32-verified TLV representation of board
 *  topology and platform configuration policy. Consumable in CAR/SRAM, MC/SCP,
 *  TF-A, EDK2, and coreboot without runtime YAML/JSON/CBOR parsing.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#ifndef OPENSFI_UPCI_WIRE_H_
#define OPENSFI_UPCI_WIRE_H_

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <opensfi/OpenSfiStatus.h>

#define UPCI_WIRE_MAGIC                    0x55504349U /* 'UPCI' */
#define UPCI_WIRE_VERSION_2                0x00020000U

/* Signed UPCI Policy Envelope (RoT / RO-key authenticated wrapper) */
#define UPCI_SIGNED_MAGIC                  0x53504355U /* 'UCPS' */
#define UPCI_SIGNED_VERSION_1              0x00010000U
#define UPCI_SIGN_ALG_ED25519              1U
#define UPCI_SIGN_ALG_HOST_CALLBACK        2U
#define UPCI_SIGN_ALG_ROT_PREVERIFIED      3U
#define UPCI_SIGNED_HEADER_SIGNED_BYTES    24U

/* Canonical UPCI Wire Tags (0x0001 - 0x0FFF) */
#define UPCI_WIRE_TAG_PLATFORM_META        0x0001U
#define UPCI_WIRE_TAG_PCIE_PORT            0x0002U
#define UPCI_WIRE_TAG_MEMORY_POLICY        0x0003U
#define UPCI_WIRE_TAG_GPIO_PIN             0x0004U
#define UPCI_WIRE_TAG_RETIMER              0x0005U
#define UPCI_WIRE_TAG_I2C_ROUTE            0x0006U
#define UPCI_WIRE_TAG_SLOT_METADATA        0x0007U
#define UPCI_WIRE_TAG_CLOCK_POWER_PHY      0x0008U
#define UPCI_WIRE_TAG_STRAP_RULE           0x0009U
#define UPCI_WIRE_TAG_BOARD_PERIPHERAL     0x000AU

/* Board Peripheral Types (Tier 0 Structural) */
#define UPCI_PERIPH_TYPE_UART              1U
#define UPCI_PERIPH_TYPE_I2C_CONTROLLER    2U
#define UPCI_PERIPH_TYPE_I2C_DEVICE        3U
#define UPCI_PERIPH_TYPE_GPIO_CONTROLLER   4U
#define UPCI_PERIPH_TYPE_SPI_CONTROLLER    5U

/* Board Peripheral Flags */
#define UPCI_PERIPH_FLAG_ENABLED           (1U << 0)
#define UPCI_PERIPH_FLAG_MMIO              (1U << 1)
#define UPCI_PERIPH_FLAG_IO_PORT           (1U << 2)
#define UPCI_PERIPH_FLAG_IRQ_ACTIVE_LOW    (1U << 3)
#define UPCI_PERIPH_FLAG_IRQ_EDGE          (1U << 4)

/* Vendor Extension Namespace (0x2000 - 0x2FFF) -- Tier 1 Escape Hatch */
#define UPCI_WIRE_TAG_VENDOR_EXT_MIN       0x2000U
#define UPCI_WIRE_TAG_VENDOR_EXT_MAX       0x2FFFU

/* Header Flags */
#define UPCI_WIRE_FLAG_STRICT_ENFORCE      (1U << 0)
#define UPCI_WIRE_FLAG_FORCE_DEFAULTS      (1U << 1)
#define UPCI_WIRE_FLAG_HAS_VENDOR_EXT      (1U << 2)

/* Bifurcation Codes */
#define UPCI_BIFUR_AUTO                    0U
#define UPCI_BIFUR_X16                     1U
#define UPCI_BIFUR_X8X8                    2U
#define UPCI_BIFUR_X4X4X4X4                3U
#define UPCI_BIFUR_X8X4X4                  4U
#define UPCI_BIFUR_X4X4X8                  5U
#define UPCI_BIFUR_X8                      6U
#define UPCI_BIFUR_X4                      7U
#define UPCI_BIFUR_X2                      8U
#define UPCI_BIFUR_X1                      9U

/* Port Flags */
#define UPCI_PORT_FLAG_ENABLED             (1U << 0)
#define UPCI_PORT_FLAG_CXL_SUPPORTED       (1U << 1)
#define UPCI_PORT_FLAG_HOTPLUG_BASIC       (1U << 2)
#define UPCI_PORT_FLAG_HOTPLUG_MANAGED     (1U << 3)

#pragma pack(push, 1)

typedef struct {
  uint32_t Magic;          /* UPCI_WIRE_MAGIC ('UPCI') */
  uint32_t Version;        /* UPCI_WIRE_VERSION_2 */
  uint32_t TotalLength;    /* Header + all TLVs in bytes */
  uint32_t Crc32;          /* IEEE 802.3 CRC32 over bytes [24..TotalLength) */
  uint32_t TargetSocID;    /* 0 = generic/multi-target */
  uint16_t TagCount;       /* Number of TLV entries */
  uint16_t Flags;          /* UPCI_WIRE_FLAG_* */
} UPCI_WIRE_HEADER;

typedef struct {
  uint16_t TagID;
  uint16_t Reserved;
  uint32_t Length;         /* Payload length in bytes (excluding 8-byte header) */
} UPCI_WIRE_TAG_HEADER;

/* Tag 0x0001: Platform Metadata */
typedef struct {
  uint16_t BoardRevision;
  uint16_t SocketCount;
  char     BoardName[32];
  char     ChassisType[16];
} UPCI_WIRE_PLATFORM_META;

/* Tag 0x0002: PCIe Port Policy (one per physical port / subport) */
typedef struct {
  uint8_t  SocketID;
  uint8_t  DieID;
  uint8_t  ControllerID;
  uint8_t  PortIndex;
  uint8_t  StartLane;
  uint8_t  LaneWidth;
  uint8_t  BifurcationMode;
  uint8_t  MaxGen;
  uint8_t  Flags;
  uint8_t  ClockDomain;
  uint16_t PhysicalSlotNumber;
  uint32_t SlotPowerLimitMw;
  char     PortName[24];
} UPCI_WIRE_PCIE_PORT;

/* Tag 0x0003: Memory / NUMA Policy */
typedef struct {
  uint8_t  SocketID;
  uint8_t  ChannelMask;
  uint16_t MaxSpeedMtps;
  uint32_t MaxMemLimitMb;  /* 0 = unlimited */
  uint32_t Flags;          /* Bit 0: ECC required, Bit 1: Interleave enable */
  uint32_t Reserved;
} UPCI_WIRE_MEMORY_POLICY;

/* Tag 0x0004: GPIO Pin */
typedef struct {
  uint8_t  SocketID;
  uint8_t  Direction;      /* 0=in, 1=out */
  uint8_t  ActiveLevel;    /* 0=low, 1=high */
  uint8_t  InterruptMode;
  uint16_t PinNumber;
  uint16_t Reserved;
  char     NetName[24];
} UPCI_WIRE_GPIO_PIN;

/* Tag 0x0005: Retimer Descriptor */
typedef struct {
  uint8_t  SocketID;
  uint8_t  ControllerID;
  uint8_t  PortIndex;
  uint8_t  RetimerType;
  uint8_t  I2cBus;
  uint8_t  I2cAddress;
  uint16_t Flags;
} UPCI_WIRE_RETIMER;

/* Tag 0x0006: Cascaded I2C Route */
#define UPCI_WIRE_MAX_I2C_HOPS 4U

typedef struct {
  uint8_t MuxAddress;
  uint8_t Channel;
} UPCI_WIRE_I2C_HOP;

typedef struct {
  uint8_t           SocketID;
  uint8_t           ControllerID;
  uint8_t           PortIndex;
  uint8_t           HostBus;
  uint8_t           HopCount;
  uint8_t           TargetAddress;
  uint16_t          Reserved;
  UPCI_WIRE_I2C_HOP Hops[UPCI_WIRE_MAX_I2C_HOPS];
} UPCI_WIRE_I2C_ROUTE;

/* Tag 0x0007: Slot Physical Metadata */
typedef struct {
  uint8_t  SocketID;
  uint8_t  ControllerID;
  uint8_t  PortIndex;
  uint8_t  FormFactor;
  uint8_t  PhysicalLocation;
  uint8_t  Reserved[3];
  char     Designation[32];
} UPCI_WIRE_SLOT_METADATA;

/* Tag 0x0008: Clocking, Power Sequencing & PHY Tuning */
typedef struct {
  uint8_t  SocketID;
  uint8_t  ControllerID;
  uint8_t  PortIndex;
  uint8_t  ClockDomain;
  uint8_t  RefClkSourceID;
  uint8_t  LossProfile;
  uint8_t  TxPresetRootPort;
  uint8_t  TxPresetEndpoint;
  uint32_t PowerOnToPerstMs;
  uint32_t PerstSettleMs;
} UPCI_WIRE_CLOCK_POWER_PHY;

/* Tag 0x000A: Board Peripheral (Tier 0 Structural: UART/I2C/GPIO/SPI) */
typedef struct {
  uint8_t  SocketID;
  uint8_t  PeripheralType; /* UPCI_PERIPH_TYPE_* */
  uint8_t  BusIndex;       /* Parent bus/controller index */
  uint8_t  BusAddress;     /* 7-bit I2C address or SPI chip-select */
  uint16_t Flags;          /* UPCI_PERIPH_FLAG_* */
  uint16_t InstanceUid;    /* ACPI _UID */
  uint64_t BaseAddress;    /* MMIO or I/O base address (0 for bus child) */
  uint32_t AddressLength;  /* Register window size in bytes */
  uint32_t IrqGsi;         /* Interrupt GSI (0 if none) */
  uint32_t ClockFreqHz;    /* Bus/baud clock in Hz */
  char     AcpiHid[12];    /* e.g. "PRP0001", "PNP0501", "ARMH0011" */
  char     Compatible[32]; /* DT/PRP0001 compatible string */
  char     Label[24];      /* Board net / human label */
} UPCI_WIRE_BOARD_PERIPHERAL;

/* Tag 0x2000..0x2FFF: Vendor Extension Header */
typedef struct {
  uint16_t PciVendorID;    /* 0x8086=Intel, 0x1022=AMD, 0x13B5=Arm, 0x1AF4=Virt */
  uint16_t SubType;
  uint32_t DataLength;
  /* Followed by opaque vendor bytes */
} UPCI_WIRE_VENDOR_EXT_HEADER;

/* Signed Policy Envelope (88 bytes fixed, immediately followed by UPCI_BLOB) */
typedef struct {
  uint32_t Magic;            /* UPCI_SIGNED_MAGIC ('UCPS') */
  uint32_t EnvelopeVersion;  /* UPCI_SIGNED_VERSION_1 */
  uint32_t Algorithm;        /* UPCI_SIGN_ALG_* */
  uint32_t KeyID;            /* Public key slot / identifier */
  uint32_t RollbackVersion;  /* Monotonic anti-rollback floor */
  uint32_t PayloadLength;    /* Size of following UPCI_BLOB */
  uint8_t  Signature[64];    /* Signature over Header[0..24) || UPCI_BLOB */
} UPCI_SIGNED_HEADER;

#pragma pack(pop)

typedef char SfiAssertUpciHdrSize[(sizeof(UPCI_WIRE_HEADER) == 24) ? 1 : -1];
typedef char SfiAssertUpciTagSize[(sizeof(UPCI_WIRE_TAG_HEADER) == 8) ? 1 : -1];
typedef char SfiAssertUpciSignedHdrSize[(sizeof(UPCI_SIGNED_HEADER) == 88) ? 1 : -1];
typedef char SfiAssertUpciPeriphSize[(sizeof(UPCI_WIRE_BOARD_PERIPHERAL) == 96) ? 1 : -1];

typedef SFIStatus (*UPCI_CRYPTO_VERIFY_FN)(
  uint32_t      Algorithm,
  uint32_t      KeyID,
  const uint8_t *HeaderBytes,
  size_t        HeaderLen,
  const uint8_t *PayloadBytes,
  size_t        PayloadLen,
  const uint8_t *Signature,
  size_t        SignatureLen
  );

/* Keyring & Granular Verification Rejection Codes */
#define UPCI_KEY_FLAG_REVOKED              (1U << 0)

#define UPCI_REJECT_NONE                   0U
#define UPCI_REJECT_UNSIGNED               1U
#define UPCI_REJECT_BAD_SIGNATURE          2U
#define UPCI_REJECT_ROLLBACK               3U
#define UPCI_REJECT_UNKNOWN_KEY            4U
#define UPCI_REJECT_REVOKED_KEY            5U
#define UPCI_REJECT_MALFORMED              6U

typedef struct {
  uint32_t      KeyID;
  uint32_t      Flags;          /* UPCI_KEY_FLAG_* */
  const uint8_t *Ed25519PubKey; /* 32-byte Ed25519 public key */
} UPCI_KEY_ENTRY;

typedef SFIStatus (*UPCI_ROLLBACK_READ_FN)(
  void     *Context,
  uint32_t *FloorOut
  );

typedef SFIStatus (*UPCI_ROLLBACK_COMMIT_FN)(
  void     *Context,
  uint32_t NewFloor
  );

/**
 * Storage- and transport-agnostic anti-rollback provider injected by host
 * firmware or platform BSP (e.g., EDK2 Tpm2CommandLib/Tpm2DeviceLib across
 * TIS/CRB/SPI/FF-A, Silicon RoT mailbox, SoC eFuses, or RPMB).
 */
typedef struct {
  void                    *Context;
  UPCI_ROLLBACK_READ_FN   ReadFloor;
  UPCI_ROLLBACK_COMMIT_FN CommitFloor;
} UPCI_ROLLBACK_STORE;

typedef struct {
  const uint8_t             *Ed25519PubKey;     /* Optional single 32-byte RO key */
  uint32_t                  MinRollbackVersion; /* Reject RollbackVersion < floor */
  bool                      RequireSignature;   /* Reject unsigned raw UPCI_BLOB */
  bool                      RotPreVerified;     /* RoT already attested staging RAM */
  UPCI_CRYPTO_VERIFY_FN     CustomVerifier;     /* Optional CryptoPkg/mbedTLS/vboot */
  const UPCI_KEY_ENTRY      *Keyring;           /* Optional multi-key rotation table */
  size_t                    KeyringCount;       /* Number of entries in Keyring */
  uint32_t                  *RejectReasonOut;   /* Optional UPCI_REJECT_* diagnostic */
  uint32_t                  *VerifiedKeyIDOut;  /* Optional KeyID that verified blob */
  const UPCI_ROLLBACK_STORE *RollbackStore;     /* Optional persistent NV rollback store */
  uint32_t                  *EffectiveFloorOut; /* Optional active rollback floor */
  bool                      *NvStoreActiveOut;  /* Optional persistent NV store indicator */
} UPCI_VERIFY_POLICY;

typedef struct {
  const uint8_t *Blob;
  size_t        BlobSize;
  size_t        Offset;
  uint16_t      Index;
  uint16_t      TagCount;
} UPCI_WIRE_ITERATOR;

#ifdef __cplusplus
extern "C" {
#endif

uint32_t
UpciWireCalculateCrc32 (
  const uint8_t *Buffer,
  size_t        Length
  );

SFIStatus
UpciWireValidate (
  const void *Blob,
  size_t     BlobSize
  );

/**
 * Unwraps an optional UPCI_SIGNED_HEADER ('UCPS') envelope (enforcing
 * signature verification and anti-rollback floor) and validates the inner
 * UPCI_BLOB ('UPCI'). Raw unsigned blobs are accepted unless
 * VerifyPolicy->RequireSignature is set.
 */
SFIStatus
UpciWireUnwrapAndValidate (
  const void               *Input,
  size_t                   InputSize,
  const UPCI_VERIFY_POLICY *VerifyPolicy,
  const uint8_t            **WireBlobOut,
  size_t                   *WireBlobSizeOut,
  bool                     *AuthenticatedOut,
  uint32_t                 *RollbackVersionOut
  );

SFIStatus
UpciWireIterInit (
  const void         *Blob,
  size_t             BlobSize,
  UPCI_WIRE_ITERATOR *Iter
  );

bool
UpciWireIterNext (
  UPCI_WIRE_ITERATOR *Iter,
  uint16_t           *TagIDOut,
  const void         **PayloadOut,
  uint32_t           *PayloadSizeOut
  );

SFIStatus
UpciWireFindFirst (
  const void *Blob,
  size_t     BlobSize,
  uint16_t   TagID,
  const void **PayloadOut,
  uint32_t   *PayloadSizeOut
  );

#ifdef __cplusplus
}
#endif

#endif /* OPENSFI_UPCI_WIRE_H_ */
