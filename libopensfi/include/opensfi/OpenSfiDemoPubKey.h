/** @file
 *  Public Reference Ed25519 Keyring for QEMU Demo Policy Verification.
 *
 *  NON-PRODUCTION TEST KEYS ONLY: models an RO firmware keyring supporting
 *  key rotation (KeyID 1 -> KeyID 2) and key revocation (KeyID 3 revoked),
 *  corresponding to upcic/keys/opensfi_demo_ed25519*.pem.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#ifndef OPENSFI_DEMO_PUBKEY_H_
#define OPENSFI_DEMO_PUBKEY_H_

#include <stdint.h>
#include <opensfi/OpenSfiUpciWire.h>

#define OPENSFI_DEMO_KEY_ID         1U
#define OPENSFI_DEMO_KEY_ID_ROTATED 2U
#define OPENSFI_DEMO_KEY_ID_REVOKED 3U

static const uint8_t gOpenSfiDemoEd25519PubKey[32] = {
  0x5aU, 0x21U, 0x9eU, 0xcaU, 0x31U, 0x5bU, 0x8dU, 0x73U,
  0x22U, 0x8bU, 0x17U, 0x38U, 0x8fU, 0xb2U, 0xfbU, 0x4bU,
  0x9cU, 0x66U, 0xb9U, 0x95U, 0x85U, 0xbdU, 0x3dU, 0x53U,
  0x2cU, 0x74U, 0xfbU, 0x21U, 0x5aU, 0x6fU, 0x91U, 0x1bU
};

static const uint8_t gOpenSfiDemoEd25519PubKey2[32] = {
  0x0fU, 0x5bU, 0x34U, 0x02U, 0x6fU, 0x27U, 0x58U, 0xf5U,
  0xf1U, 0x7dU, 0x80U, 0x5cU, 0xb2U, 0x3dU, 0x4eU, 0xfeU,
  0xf6U, 0x04U, 0x54U, 0xf3U, 0x6aU, 0xbbU, 0x57U, 0xc5U,
  0x06U, 0x17U, 0x54U, 0x5fU, 0xd5U, 0x5cU, 0x3bU, 0x9aU
};

static const uint8_t gOpenSfiDemoEd25519PubKey3Revoked[32] = {
  0xfbU, 0xc3U, 0x20U, 0xf1U, 0x3aU, 0x26U, 0x64U, 0x27U,
  0x0fU, 0xb6U, 0xd5U, 0xe8U, 0x9bU, 0xd6U, 0x6bU, 0xbbU,
  0xcaU, 0x53U, 0xb0U, 0x28U, 0x2dU, 0xd7U, 0x2fU, 0xc3U,
  0xc3U, 0xecU, 0x0aU, 0x94U, 0xaaU, 0x95U, 0xe7U, 0x32U
};

static const UPCI_KEY_ENTRY gOpenSfiDemoKeyring[3] = {
  { OPENSFI_DEMO_KEY_ID,         0U,                    gOpenSfiDemoEd25519PubKey },
  { OPENSFI_DEMO_KEY_ID_ROTATED, 0U,                    gOpenSfiDemoEd25519PubKey2 },
  { OPENSFI_DEMO_KEY_ID_REVOKED, UPCI_KEY_FLAG_REVOKED, gOpenSfiDemoEd25519PubKey3Revoked }
};

#define OPENSFI_DEMO_KEYRING_COUNT (sizeof(gOpenSfiDemoKeyring) / sizeof(gOpenSfiDemoKeyring[0]))

#endif /* OPENSFI_DEMO_PUBKEY_H_ */
