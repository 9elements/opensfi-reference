/** @file
 *  OPEN_SFI_PROTOCOL definition for DXE consumers.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#ifndef OPENSFI_PROTOCOL_H_
#define OPENSFI_PROTOCOL_H_

#include <opensfi/OpenSfi.h>

typedef struct _OPEN_SFI_PROTOCOL OPEN_SFI_PROTOCOL;

typedef
EFI_STATUS
(EFIAPI *OPEN_SFI_PROTOCOL_GET_TRANSFER_LIST)(
  IN  OPEN_SFI_PROTOCOL     *This,
  OUT CONST XFERLIST_HEADER **TransferList,
  OUT UINT32                *TransferListSize
  );

struct _OPEN_SFI_PROTOCOL {
  UINT32                              Version;
  OPEN_SFI_PROTOCOL_GET_TRANSFER_LIST GetTransferList;
};

#define OPEN_SFI_PROTOCOL_VERSION_1 0x00010000U

extern EFI_GUID gOpenSfiProtocolGuid;

#endif /* OPENSFI_PROTOCOL_H_ */
