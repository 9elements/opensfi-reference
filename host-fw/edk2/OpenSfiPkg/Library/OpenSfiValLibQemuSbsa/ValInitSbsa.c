/** @file
 *  Registers upcic-compiled static fallback UPCI wire blob for QEMU SBSA VAL.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include <Base.h>
#include "../../Core/vals/qemu_sbsa/QemuSbsaVal.h"
#include <UpciStaticBlob_qemu_sbsa_server.h>

RETURN_STATUS
EFIAPI
OpenSfiValQemuSbsaConstructor (
  VOID
  )
{
  QemuSbsaValSetContext (
    NULL,
    gUpciStaticBlob_qemu_sbsa_server,
    UPCI_STATIC_BLOB_QEMU_SBSA_SERVER_SIZE
    );
  return RETURN_SUCCESS;
}
