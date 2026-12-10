/** @file
 *  UPCI v0.2 Freestanding Binary Wire Format Validation & Iteration Engine.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include <opensfi/OpenSfiUpciWire.h>
#include <opensfi/OpenSfiCrypto.h>
#include "SfiMem.h"

uint32_t
UpciWireCalculateCrc32 (
  const uint8_t *Buffer,
  size_t        Length
  )
{
  uint32_t Crc;
  size_t   Idx;
  int      Bit;

  if (Buffer == NULL) {
    return 0U;
  }

  Crc = 0xFFFFFFFFU;
  for (Idx = 0; Idx < Length; Idx++) {
    Crc ^= (uint32_t)Buffer[Idx];
    for (Bit = 0; Bit < 8; Bit++) {
      if ((Crc & 1U) != 0U) {
        Crc = (Crc >> 1) ^ 0xEDB88320U;
      } else {
        Crc >>= 1;
      }
    }
  }
  return ~Crc;
}

SFIStatus
UpciWireValidate (
  const void *Blob,
  size_t     BlobSize
  )
{
  UPCI_WIRE_HEADER     Hdr;
  UPCI_WIRE_TAG_HEADER TagHdr;
  const uint8_t        *Bytes;
  uint32_t             CalcCrc;
  size_t               Offset;
  uint16_t             Idx;

  if (Blob == NULL || BlobSize < sizeof(UPCI_WIRE_HEADER)) {
    return SFI_STATUS_INVALID_PARAMETER;
  }

  Bytes = (const uint8_t *)Blob;
  SfiMemCopy(&Hdr, Bytes, sizeof(Hdr));

  if (Hdr.Magic != UPCI_WIRE_MAGIC) {
    return SFI_STATUS_INVALID_FORMAT;
  }

  if (Hdr.Version != UPCI_WIRE_VERSION_2) {
    return SFI_STATUS_INVALID_FORMAT;
  }

  if (Hdr.TotalLength < sizeof(UPCI_WIRE_HEADER) ||
      (size_t)Hdr.TotalLength > BlobSize) {
    return SFI_STATUS_BUFFER_TOO_SMALL;
  }

  CalcCrc = UpciWireCalculateCrc32(
    Bytes + sizeof(UPCI_WIRE_HEADER),
    (size_t)Hdr.TotalLength - sizeof(UPCI_WIRE_HEADER)
    );
  if (CalcCrc != Hdr.Crc32) {
    return SFI_STATUS_CHECKSUM_MISMATCH;
  }

  Offset = sizeof(UPCI_WIRE_HEADER);
  for (Idx = 0; Idx < Hdr.TagCount; Idx++) {
    if ((size_t)Hdr.TotalLength - Offset < sizeof(UPCI_WIRE_TAG_HEADER)) {
      return SFI_STATUS_INVALID_FORMAT;
    }
    SfiMemCopy(&TagHdr, Bytes + Offset, sizeof(TagHdr));
    Offset += sizeof(UPCI_WIRE_TAG_HEADER);
    if ((size_t)TagHdr.Length > (size_t)Hdr.TotalLength - Offset) {
      return SFI_STATUS_INVALID_FORMAT;
    }
    Offset += (size_t)TagHdr.Length;
  }

  if (Offset != (size_t)Hdr.TotalLength) {
    return SFI_STATUS_INVALID_FORMAT;
  }

  return SFI_SUCCESS;
}

SFIStatus
UpciWireUnwrapAndValidate (
  const void               *Input,
  size_t                   InputSize,
  const UPCI_VERIFY_POLICY *VerifyPolicy,
  const uint8_t            **WireBlobOut,
  size_t                   *WireBlobSizeOut,
  bool                     *AuthenticatedOut,
  uint32_t                 *RollbackVersionOut
  )
{
  const uint8_t      *Bytes;
  uint32_t           Magic;
  SFIStatus          Status;
  UPCI_SIGNED_HEADER SigHdr;
  const uint8_t      *InnerBlob;
  size_t             InnerSize;
  uint32_t           EffectiveMin;
  bool               NvActive;

  if (Input == NULL || InputSize < sizeof(uint32_t) ||
      WireBlobOut == NULL || WireBlobSizeOut == NULL) {
    return SFI_STATUS_INVALID_PARAMETER;
  }

  *WireBlobOut     = NULL;
  *WireBlobSizeOut = 0U;
  if (AuthenticatedOut != NULL) {
    *AuthenticatedOut = false;
  }
  if (RollbackVersionOut != NULL) {
    *RollbackVersionOut = 0U;
  }
  if (VerifyPolicy != NULL && VerifyPolicy->RejectReasonOut != NULL) {
    *VerifyPolicy->RejectReasonOut = UPCI_REJECT_NONE;
  }
  if (VerifyPolicy != NULL && VerifyPolicy->VerifiedKeyIDOut != NULL) {
    *VerifyPolicy->VerifiedKeyIDOut = 0U;
  }

  EffectiveMin = (VerifyPolicy != NULL) ? VerifyPolicy->MinRollbackVersion : 0U;
  NvActive     = false;
  if (VerifyPolicy != NULL &&
      VerifyPolicy->RollbackStore != NULL &&
      VerifyPolicy->RollbackStore->ReadFloor != NULL) {
    uint32_t  StoredFloor;
    SFIStatus RbStatus;

    StoredFloor = 0U;
    RbStatus    = VerifyPolicy->RollbackStore->ReadFloor(
      VerifyPolicy->RollbackStore->Context,
      &StoredFloor
      );
    if (RbStatus == SFI_SUCCESS) {
      NvActive = true;
      if (StoredFloor > EffectiveMin) {
        EffectiveMin = StoredFloor;
      }
    } else if (RbStatus != SFI_STATUS_NOT_FOUND) {
      if (VerifyPolicy->RejectReasonOut != NULL) {
        *VerifyPolicy->RejectReasonOut = UPCI_REJECT_ROLLBACK;
      }
      if (VerifyPolicy->EffectiveFloorOut != NULL) {
        *VerifyPolicy->EffectiveFloorOut = EffectiveMin;
      }
      if (VerifyPolicy->NvStoreActiveOut != NULL) {
        *VerifyPolicy->NvStoreActiveOut = false;
      }
      return SFI_STATUS_SECURITY_VIOLATION;
    }
  }
  if (VerifyPolicy != NULL && VerifyPolicy->EffectiveFloorOut != NULL) {
    *VerifyPolicy->EffectiveFloorOut = EffectiveMin;
  }
  if (VerifyPolicy != NULL && VerifyPolicy->NvStoreActiveOut != NULL) {
    *VerifyPolicy->NvStoreActiveOut = NvActive;
  }

  Bytes = (const uint8_t *)Input;
  SfiMemCopy(&Magic, Bytes, sizeof(Magic));

  if (Magic == UPCI_SIGNED_MAGIC) {
    if (InputSize < sizeof(UPCI_SIGNED_HEADER)) {
      if (VerifyPolicy != NULL && VerifyPolicy->RejectReasonOut != NULL) {
        *VerifyPolicy->RejectReasonOut = UPCI_REJECT_MALFORMED;
      }
      return SFI_STATUS_BUFFER_TOO_SMALL;
    }
    SfiMemCopy(&SigHdr, Bytes, sizeof(SigHdr));
    if (SigHdr.EnvelopeVersion != UPCI_SIGNED_VERSION_1) {
      if (VerifyPolicy != NULL && VerifyPolicy->RejectReasonOut != NULL) {
        *VerifyPolicy->RejectReasonOut = UPCI_REJECT_MALFORMED;
      }
      return SFI_STATUS_INVALID_FORMAT;
    }
    if (SigHdr.PayloadLength < sizeof(UPCI_WIRE_HEADER) ||
        (size_t)SigHdr.PayloadLength > InputSize - sizeof(UPCI_SIGNED_HEADER)) {
      if (VerifyPolicy != NULL && VerifyPolicy->RejectReasonOut != NULL) {
        *VerifyPolicy->RejectReasonOut = UPCI_REJECT_MALFORMED;
      }
      return SFI_STATUS_BUFFER_TOO_SMALL;
    }

    if (RollbackVersionOut != NULL) {
      *RollbackVersionOut = SigHdr.RollbackVersion;
    }

    if (VerifyPolicy != NULL && SigHdr.RollbackVersion < EffectiveMin) {
      if (VerifyPolicy->RejectReasonOut != NULL) {
        *VerifyPolicy->RejectReasonOut = UPCI_REJECT_ROLLBACK;
      }
      return SFI_STATUS_SECURITY_VIOLATION;
    }

    InnerBlob = Bytes + sizeof(UPCI_SIGNED_HEADER);
    InnerSize = (size_t)SigHdr.PayloadLength;

    if (VerifyPolicy != NULL && VerifyPolicy->CustomVerifier != NULL) {
      Status = VerifyPolicy->CustomVerifier(
        SigHdr.Algorithm,
        SigHdr.KeyID,
        Bytes,
        UPCI_SIGNED_HEADER_SIGNED_BYTES,
        InnerBlob,
        InnerSize,
        SigHdr.Signature,
        sizeof(SigHdr.Signature)
        );
      if (SFI_IS_ERROR(Status)) {
        if (VerifyPolicy->RejectReasonOut != NULL) {
          *VerifyPolicy->RejectReasonOut = UPCI_REJECT_BAD_SIGNATURE;
        }
        return SFI_STATUS_SECURITY_VIOLATION;
      }
    } else if (VerifyPolicy != NULL &&
               VerifyPolicy->RotPreVerified &&
               SigHdr.Algorithm == UPCI_SIGN_ALG_ROT_PREVERIFIED) {
      /* Hardware RoT attested staging memory before AP release. */
    } else if (SigHdr.Algorithm == UPCI_SIGN_ALG_ED25519 && VerifyPolicy != NULL) {
      const uint8_t *VerifyKey;

      VerifyKey = NULL;
      if (VerifyPolicy->Keyring != NULL && VerifyPolicy->KeyringCount > 0U) {
        size_t KIdx;
        bool   Found;

        Found = false;
        for (KIdx = 0U; KIdx < VerifyPolicy->KeyringCount; KIdx++) {
          if (VerifyPolicy->Keyring[KIdx].KeyID == SigHdr.KeyID) {
            Found = true;
            if ((VerifyPolicy->Keyring[KIdx].Flags & UPCI_KEY_FLAG_REVOKED) != 0U) {
              if (VerifyPolicy->RejectReasonOut != NULL) {
                *VerifyPolicy->RejectReasonOut = UPCI_REJECT_REVOKED_KEY;
              }
              return SFI_STATUS_SECURITY_VIOLATION;
            }
            VerifyKey = VerifyPolicy->Keyring[KIdx].Ed25519PubKey;
            break;
          }
        }
        if (!Found) {
          if (VerifyPolicy->RejectReasonOut != NULL) {
            *VerifyPolicy->RejectReasonOut = UPCI_REJECT_UNKNOWN_KEY;
          }
          return SFI_STATUS_SECURITY_VIOLATION;
        }
      } else {
        VerifyKey = VerifyPolicy->Ed25519PubKey;
      }

      if (VerifyKey == NULL) {
        if (VerifyPolicy->RejectReasonOut != NULL) {
          *VerifyPolicy->RejectReasonOut = UPCI_REJECT_UNKNOWN_KEY;
        }
        return SFI_STATUS_SECURITY_VIOLATION;
      }

      if (!OpenSfiEd25519VerifySplit(
            VerifyKey,
            SigHdr.Signature,
            Bytes,
            UPCI_SIGNED_HEADER_SIGNED_BYTES,
            InnerBlob,
            InnerSize
            )) {
        if (VerifyPolicy->RejectReasonOut != NULL) {
          *VerifyPolicy->RejectReasonOut = UPCI_REJECT_BAD_SIGNATURE;
        }
        return SFI_STATUS_SECURITY_VIOLATION;
      }
    } else {
      if (VerifyPolicy != NULL && VerifyPolicy->RejectReasonOut != NULL) {
        *VerifyPolicy->RejectReasonOut = UPCI_REJECT_BAD_SIGNATURE;
      }
      return SFI_STATUS_SECURITY_VIOLATION;
    }

    Status = UpciWireValidate(InnerBlob, InnerSize);
    if (SFI_IS_ERROR(Status)) {
      if (VerifyPolicy != NULL && VerifyPolicy->RejectReasonOut != NULL) {
        *VerifyPolicy->RejectReasonOut = UPCI_REJECT_MALFORMED;
      }
      return Status;
    }

    if (NvActive &&
        SigHdr.RollbackVersion > EffectiveMin &&
        VerifyPolicy->RollbackStore != NULL &&
        VerifyPolicy->RollbackStore->CommitFloor != NULL) {
      Status = VerifyPolicy->RollbackStore->CommitFloor(
        VerifyPolicy->RollbackStore->Context,
        SigHdr.RollbackVersion
        );
      if (SFI_IS_ERROR(Status)) {
        if (VerifyPolicy->RejectReasonOut != NULL) {
          *VerifyPolicy->RejectReasonOut = UPCI_REJECT_ROLLBACK;
        }
        return Status;
      }
      EffectiveMin = SigHdr.RollbackVersion;
      if (VerifyPolicy->EffectiveFloorOut != NULL) {
        *VerifyPolicy->EffectiveFloorOut = EffectiveMin;
      }
    }

    *WireBlobOut     = InnerBlob;
    *WireBlobSizeOut = InnerSize;
    if (AuthenticatedOut != NULL) {
      *AuthenticatedOut = true;
    }
    if (RollbackVersionOut != NULL) {
      *RollbackVersionOut = SigHdr.RollbackVersion;
    }
    if (VerifyPolicy != NULL && VerifyPolicy->VerifiedKeyIDOut != NULL) {
      *VerifyPolicy->VerifiedKeyIDOut = SigHdr.KeyID;
    }
    return SFI_SUCCESS;
  }

  if (VerifyPolicy != NULL && (VerifyPolicy->RequireSignature || NvActive)) {
    if (VerifyPolicy->RejectReasonOut != NULL) {
      *VerifyPolicy->RejectReasonOut = UPCI_REJECT_UNSIGNED;
    }
    return SFI_STATUS_SECURITY_VIOLATION;
  }

  Status = UpciWireValidate(Input, InputSize);
  if (SFI_IS_ERROR(Status)) {
    if (VerifyPolicy != NULL && VerifyPolicy->RejectReasonOut != NULL) {
      *VerifyPolicy->RejectReasonOut = UPCI_REJECT_MALFORMED;
    }
    return Status;
  }

  *WireBlobOut     = Bytes;
  *WireBlobSizeOut = InputSize;
  return SFI_SUCCESS;
}

SFIStatus
UpciWireIterInit (
  const void         *Blob,
  size_t             BlobSize,
  UPCI_WIRE_ITERATOR *Iter
  )
{
  SFIStatus        Status;
  UPCI_WIRE_HEADER Hdr;

  if (Iter == NULL) {
    return SFI_STATUS_INVALID_PARAMETER;
  }

  Status = UpciWireValidate(Blob, BlobSize);
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  SfiMemCopy(&Hdr, Blob, sizeof(Hdr));
  Iter->Blob     = (const uint8_t *)Blob;
  Iter->BlobSize = (size_t)Hdr.TotalLength;
  Iter->Offset   = sizeof(UPCI_WIRE_HEADER);
  Iter->Index    = 0U;
  Iter->TagCount = Hdr.TagCount;
  return SFI_SUCCESS;
}

bool
UpciWireIterNext (
  UPCI_WIRE_ITERATOR *Iter,
  uint16_t           *TagIDOut,
  const void         **PayloadOut,
  uint32_t           *PayloadSizeOut
  )
{
  UPCI_WIRE_TAG_HEADER TagHdr;

  if (Iter == NULL || Iter->Blob == NULL || Iter->Index >= Iter->TagCount) {
    return false;
  }

  if (Iter->BlobSize - Iter->Offset < sizeof(UPCI_WIRE_TAG_HEADER)) {
    return false;
  }

  SfiMemCopy(&TagHdr, Iter->Blob + Iter->Offset, sizeof(TagHdr));
  Iter->Offset += sizeof(UPCI_WIRE_TAG_HEADER);
  if ((size_t)TagHdr.Length > Iter->BlobSize - Iter->Offset) {
    return false;
  }

  if (TagIDOut != NULL) {
    *TagIDOut = TagHdr.TagID;
  }
  if (PayloadOut != NULL) {
    *PayloadOut = Iter->Blob + Iter->Offset;
  }
  if (PayloadSizeOut != NULL) {
    *PayloadSizeOut = TagHdr.Length;
  }

  Iter->Offset += (size_t)TagHdr.Length;
  Iter->Index++;
  return true;
}

SFIStatus
UpciWireFindFirst (
  const void *Blob,
  size_t     BlobSize,
  uint16_t   TagID,
  const void **PayloadOut,
  uint32_t   *PayloadSizeOut
  )
{
  UPCI_WIRE_ITERATOR Iter;
  SFIStatus          Status;
  uint16_t           CurTag;
  const void         *CurPayload;
  uint32_t           CurSize;

  if (PayloadOut == NULL) {
    return SFI_STATUS_INVALID_PARAMETER;
  }

  Status = UpciWireIterInit(Blob, BlobSize, &Iter);
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  while (UpciWireIterNext(&Iter, &CurTag, &CurPayload, &CurSize)) {
    if (CurTag == TagID) {
      *PayloadOut = CurPayload;
      if (PayloadSizeOut != NULL) {
        *PayloadSizeOut = CurSize;
      }
      return SFI_SUCCESS;
    }
  }

  return SFI_STATUS_NOT_FOUND;
}
