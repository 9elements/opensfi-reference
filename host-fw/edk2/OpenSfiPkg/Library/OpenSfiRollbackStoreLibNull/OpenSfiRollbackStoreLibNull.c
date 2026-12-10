/** @file
 *  Null OpenSfiRollbackStoreLib implementation.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include <Library/OpenSfiRollbackStoreLib.h>

EFI_STATUS
EFIAPI
OpenSfiGetRollbackStore (
  OUT CONST UPCI_ROLLBACK_STORE  **Store
  )
{
  if (Store != NULL) {
    *Store = NULL;
  }
  return EFI_UNSUPPORTED;
}
