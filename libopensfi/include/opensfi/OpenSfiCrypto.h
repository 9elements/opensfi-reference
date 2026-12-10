/** @file
 *  Freestanding SHA-512 & RFC 8032 Ed25519 Verification Primitives.
 *
 *  Zero-libc, zero-heap, strict C89 implementation intended for CAR/SRAM,
 *  TF-A BL2, EDK2 PEI/DXE, coreboot, and U-Boot policy authentication when
 *  a host crypto callback is not supplied.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#ifndef OPENSFI_CRYPTO_H_
#define OPENSFI_CRYPTO_H_

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#define OPENSFI_ED25519_PUBKEY_SIZE  32U
#define OPENSFI_ED25519_SIG_SIZE     64U
#define OPENSFI_SHA512_DIGEST_SIZE   64U

typedef struct {
  uint64_t State[8];
  uint64_t TotalBytesLo;
  uint64_t TotalBytesHi;
  uint32_t BufUsed;
  uint8_t  Buffer[128];
} OPENSFI_SHA512_CTX;

#ifdef __cplusplus
extern "C" {
#endif

void
OpenSfiSha512Init (
  OPENSFI_SHA512_CTX *Ctx
  );

void
OpenSfiSha512Update (
  OPENSFI_SHA512_CTX *Ctx,
  const uint8_t      *Data,
  size_t             Length
  );

void
OpenSfiSha512Final (
  OPENSFI_SHA512_CTX *Ctx,
  uint8_t            DigestOut[OPENSFI_SHA512_DIGEST_SIZE]
  );

/**
 * Verifies an RFC 8032 Ed25519 signature over (Part1 || Part2).
 * Two-part interface avoids heap allocation when verifying header + payload.
 */
bool
OpenSfiEd25519VerifySplit (
  const uint8_t PubKey[OPENSFI_ED25519_PUBKEY_SIZE],
  const uint8_t Signature[OPENSFI_ED25519_SIG_SIZE],
  const uint8_t *Part1,
  size_t        Part1Len,
  const uint8_t *Part2,
  size_t        Part2Len
  );

bool
OpenSfiEd25519Verify (
  const uint8_t PubKey[OPENSFI_ED25519_PUBKEY_SIZE],
  const uint8_t Signature[OPENSFI_ED25519_SIG_SIZE],
  const uint8_t *Message,
  size_t        MessageLen
  );

#ifdef __cplusplus
}
#endif

#endif /* OPENSFI_CRYPTO_H_ */
