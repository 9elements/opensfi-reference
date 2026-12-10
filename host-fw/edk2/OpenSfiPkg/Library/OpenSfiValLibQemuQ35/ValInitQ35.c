/** @file
 *  Registers upcic-compiled static fallback UPCI wire blob for QEMU Q35 VAL.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include <Base.h>
#include "../../Core/vals/qemu_q35/QemuQ35Val.h"
#include <UpciStaticBlob_qemu_q35_baseline.h>

RETURN_STATUS
EFIAPI
OpenSfiValQemuQ35Constructor (
  VOID
  )
{
  QemuQ35ValSetStaticFallback (
    gUpciStaticBlob_qemu_q35_baseline,
    UPCI_STATIC_BLOB_QEMU_Q35_BASELINE_SIZE
    );
  return RETURN_SUCCESS;
}
