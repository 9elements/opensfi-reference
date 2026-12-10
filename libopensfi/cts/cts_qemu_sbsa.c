/** @file
 *  CTS Runner for QEMU ARM64 SBSA VAL.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include "CtsV05.h"
#include "../vals/qemu_sbsa/QemuSbsaVal.h"

static bool gSimArmSbsaPresent = true;

static uint64_t
MockMidr (
  void
  )
{
  /* Arm Cortex-A57 implementer 0x41 vs non-Arm implementer 0x00 */
  return gSimArmSbsaPresent ? 0x411FD070ULL : 0x00000000ULL;
}

static void
SetSbsaSocMode (
  bool Supported
  )
{
  gSimArmSbsaPresent = Supported;
  QemuSbsaValSetTestMidrHook(MockMidr);
}

int
main (
  void
  )
{
  return RunOpenSfiCtsV05("QEMU ARM64 SBSA VAL", SetSbsaSocMode);
}
