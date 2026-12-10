/** @file
 *  openSFI FAS v0.5 Conformance Test Suite (CTS) Runner Header.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#ifndef OPENSFI_CTS_V05_H_
#define OPENSFI_CTS_V05_H_

#include <opensfi/OpenSfi.h>
#include <opensfi/OpenSfiSmbiosAcpi.h>

typedef void (*CTS_SOC_MODE_FN)(bool SupportedSoc);

int
RunOpenSfiCtsV05 (
  const char      *TargetName,
  CTS_SOC_MODE_FN SetSocMode
  );

#endif /* OPENSFI_CTS_V05_H_ */
