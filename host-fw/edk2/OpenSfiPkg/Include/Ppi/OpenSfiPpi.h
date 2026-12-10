/** @file
 *  OPEN_SFI_PPI definition.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#ifndef OPENSFI_PPI_H_
#define OPENSFI_PPI_H_

#include <opensfi/OpenSfi.h>

typedef struct _OPEN_SFI_PPI OPEN_SFI_PPI;

typedef
EFI_STATUS
(EFIAPI *OPEN_SFI_PPI_GET_TRANSFER_LIST)(
  IN  OPEN_SFI_PPI          *This,
  OUT CONST XFERLIST_HEADER **TransferList,
  OUT UINT32                *TransferListSize
  );

struct _OPEN_SFI_PPI {
  UINT32                         Version;
  OPEN_SFI_PPI_GET_TRANSFER_LIST GetTransferList;
};

#define OPEN_SFI_PPI_VERSION_1 0x00010000U

extern EFI_GUID gOpenSfiPpiGuid;

#endif /* OPENSFI_PPI_H_ */
