/** @file
 *  Host-Firmware Pluggable Anti-Rollback Store Library Interface.
 *
 *  Allows platform firmware to supply a storage- and transport-agnostic
 *  UPCI_ROLLBACK_STORE backed by native platform security services (e.g.,
 *  EDK2 SecurityPkg Tpm2CommandLib/Tpm2DeviceLib across TIS/CRB/SPI/FF-A,
 *  Silicon RoT IPC, or SoC eFuses) without coupling libopensfi to any
 *  specific TPM transport or hardware policy.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#ifndef OPENSFI_ROLLBACK_STORE_LIB_H_
#define OPENSFI_ROLLBACK_STORE_LIB_H_

#include <Uefi/UefiBaseType.h>
#include <opensfi/OpenSfiUpciWire.h>

/**
 * Retrieves an optional persistent anti-rollback store provided by host
 * firmware. Returns EFI_NOT_FOUND / EFI_UNSUPPORTED when no persistent store
 * is active on the current platform.
 */
EFI_STATUS
EFIAPI
OpenSfiGetRollbackStore (
  OUT CONST UPCI_ROLLBACK_STORE  **Store
  );

#endif /* OPENSFI_ROLLBACK_STORE_LIB_H_ */
