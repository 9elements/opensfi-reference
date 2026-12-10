/** @file
 *  Normative Firmware Handoff v2 Transfer List (0x4A0FB10B) Implementation.
 *
 *  Zero-dependency freestanding C implementation matching Arm Firmware Handoff
 *  Protocol v2 and openSFI FAS v0.5 Section 8.6 byte-for-byte.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include <opensfi/OpenSfiTransferList.h>
#include "SfiMem.h"

static uint8_t
ComputeByteSum (
  const uint8_t *Data,
  uint32_t      Length
  )
{
  uint8_t  Sum;
  uint32_t Idx;

  Sum = 0;
  for (Idx = 0; Idx < Length; Idx++) {
    Sum = (uint8_t)(Sum + Data[Idx]);
  }
  return Sum;
}

void
XferListUpdateChecksum (
  XFERLIST_HEADER *Header
  )
{
  uint8_t Sum;

  if (Header == NULL || Header->UsedSize < sizeof(XFERLIST_HEADER)) {
    return;
  }
  Header->Checksum = 0;
  if ((Header->Flags & XFERLIST_FL_HAS_CHECKSUM) == 0U) {
    return;
  }
  Sum = ComputeByteSum((const uint8_t *)Header, Header->UsedSize);
  Header->Checksum = (uint8_t)(0x100U - (uint32_t)Sum);
}

SFIStatus
XferListInit (
  XFERLIST_HEADER *Header,
  uint32_t        TotalSize
  )
{
  if (Header == NULL || TotalSize < sizeof(XFERLIST_HEADER)) {
    return SFI_STATUS_INVALID_PARAMETER;
  }

  SfiMemZero(Header, TotalSize);
  Header->Signature  = XFERLIST_SIGNATURE;
  Header->Version    = (uint8_t)XFERLIST_VERSION;
  Header->HeaderSize = (uint8_t)sizeof(XFERLIST_HEADER);
  Header->Alignment  = (uint8_t)XFERLIST_DEFAULT_ALIGNMENT_POW2;
  Header->UsedSize   = (uint32_t)sizeof(XFERLIST_HEADER);
  Header->TotalSize  = TotalSize;
  Header->Flags      = XFERLIST_FL_HAS_CHECKSUM;
  Header->Reserved   = 0U;

  XferListUpdateChecksum(Header);
  return SFI_SUCCESS;
}

SFIStatus
XferListValidate (
  const XFERLIST_HEADER *Header,
  uint32_t              MaxBufferSize
  )
{
  uint32_t                    Offset;
  uint32_t                    Step;
  const XFERLIST_ENTRY_HEADER *Entry;

  if (Header == NULL || MaxBufferSize < sizeof(XFERLIST_HEADER)) {
    return SFI_STATUS_INVALID_PARAMETER;
  }

  if (Header->Signature != XFERLIST_SIGNATURE) {
    return SFI_STATUS_INVALID_FORMAT;
  }

  if (Header->Version < 1U || Header->Version > XFERLIST_VERSION) {
    return SFI_STATUS_INVALID_FORMAT;
  }

  if (Header->HeaderSize < sizeof(XFERLIST_HEADER)) {
    return SFI_STATUS_INVALID_FORMAT;
  }

  if (Header->TotalSize > MaxBufferSize ||
      Header->UsedSize < Header->HeaderSize ||
      Header->UsedSize > Header->TotalSize) {
    return SFI_STATUS_BUFFER_TOO_SMALL;
  }

  if ((Header->Flags & XFERLIST_FL_HAS_CHECKSUM) != 0U) {
    if (ComputeByteSum((const uint8_t *)Header, Header->UsedSize) != 0U) {
      return SFI_STATUS_CHECKSUM_MISMATCH;
    }
  }

  Offset = Header->HeaderSize;
  while (Offset < Header->UsedSize) {
    if (Header->UsedSize - Offset < sizeof(XFERLIST_ENTRY_HEADER)) {
      return SFI_STATUS_INVALID_FORMAT;
    }
    Entry = (const XFERLIST_ENTRY_HEADER *)((const uint8_t *)Header + Offset);
    if (Entry->HeaderSize < sizeof(XFERLIST_ENTRY_HEADER)) {
      return SFI_STATUS_INVALID_FORMAT;
    }
    if (Entry->HeaderSize > Header->UsedSize - Offset) {
      return SFI_STATUS_INVALID_FORMAT;
    }
    if (Entry->DataSize > Header->UsedSize - Offset - Entry->HeaderSize) {
      return SFI_STATUS_INVALID_FORMAT;
    }
    Step = SfiAlignUp32((uint32_t)Entry->HeaderSize + Entry->DataSize, 8U);
    if (Step == 0U || Step > Header->UsedSize - Offset) {
      /* Final entry may omit trailing padding beyond UsedSize */
      if (Offset + (uint32_t)Entry->HeaderSize + Entry->DataSize == Header->UsedSize) {
        break;
      }
      return SFI_STATUS_INVALID_FORMAT;
    }
    Offset += Step;
  }

  return SFI_SUCCESS;
}

SFIStatus
XferListAppendSplit (
  XFERLIST_HEADER *Header,
  uint32_t        TagID,
  const void      *Prefix,
  uint32_t        PrefixSize,
  const void      *Suffix,
  uint32_t        SuffixSize
  )
{
  uint32_t              TotalPayload;
  uint32_t              EntrySize;
  uint32_t              AlignedEntrySize;
  uint32_t              AlignedOffset;
  uint8_t               *Base;
  XFERLIST_ENTRY_HEADER *Entry;

  if (Header == NULL || Header->Signature != XFERLIST_SIGNATURE) {
    return SFI_STATUS_INVALID_PARAMETER;
  }

  if ((Prefix == NULL && PrefixSize > 0U) || (Suffix == NULL && SuffixSize > 0U)) {
    return SFI_STATUS_INVALID_PARAMETER;
  }

  if (TagID > 0x00FFFFFFU) {
    return SFI_STATUS_INVALID_PARAMETER;
  }

  if (PrefixSize > 0xFFFFFFFFU - SuffixSize) {
    return SFI_STATUS_BUFFER_TOO_SMALL;
  }
  TotalPayload = PrefixSize + SuffixSize;

  if (TotalPayload > 0xFFFFFFFFU - (uint32_t)sizeof(XFERLIST_ENTRY_HEADER) - 8U) {
    return SFI_STATUS_BUFFER_TOO_SMALL;
  }

  AlignedOffset = SfiAlignUp32(Header->UsedSize, 8U);
  EntrySize = (uint32_t)sizeof(XFERLIST_ENTRY_HEADER) + TotalPayload;
  AlignedEntrySize = SfiAlignUp32(EntrySize, 8U);

  if (AlignedOffset > Header->TotalSize ||
      AlignedEntrySize > Header->TotalSize - AlignedOffset) {
    return SFI_STATUS_TRANSFER_LIST_FULL;
  }

  Base = (uint8_t *)Header;
  if (AlignedOffset > Header->UsedSize) {
    SfiMemZero(Base + Header->UsedSize, AlignedOffset - Header->UsedSize);
  }

  Entry = (XFERLIST_ENTRY_HEADER *)(Base + AlignedOffset);
  XferListEntrySetTagID(Entry, TagID);
  Entry->HeaderSize = (uint8_t)sizeof(XFERLIST_ENTRY_HEADER);
  Entry->DataSize   = TotalPayload;

  if (PrefixSize > 0U) {
    SfiMemCopy(Base + AlignedOffset + sizeof(XFERLIST_ENTRY_HEADER), Prefix, PrefixSize);
  }
  if (SuffixSize > 0U) {
    SfiMemCopy(
      Base + AlignedOffset + sizeof(XFERLIST_ENTRY_HEADER) + PrefixSize,
      Suffix,
      SuffixSize
      );
  }

  if (AlignedEntrySize > EntrySize) {
    SfiMemZero(Base + AlignedOffset + EntrySize, AlignedEntrySize - EntrySize);
  }

  Header->UsedSize = AlignedOffset + AlignedEntrySize;
  XferListUpdateChecksum(Header);
  return SFI_SUCCESS;
}

SFIStatus
XferListAppend (
  XFERLIST_HEADER *Header,
  uint32_t        TagID,
  const void      *Payload,
  uint32_t        PayloadSize
  )
{
  return XferListAppendSplit(Header, TagID, Payload, PayloadSize, NULL, 0U);
}

SFIStatus
XferListReserveEntry (
  XFERLIST_HEADER *Header,
  uint32_t        TagID,
  uint32_t        PayloadSize,
  void            **PayloadOut
  )
{
  uint32_t              EntrySize;
  uint32_t              AlignedEntrySize;
  uint32_t              AlignedOffset;
  uint8_t               *Base;
  XFERLIST_ENTRY_HEADER *Entry;

  if (Header == NULL || Header->Signature != XFERLIST_SIGNATURE || PayloadOut == NULL) {
    return SFI_STATUS_INVALID_PARAMETER;
  }

  if (TagID > 0x00FFFFFFU) {
    return SFI_STATUS_INVALID_PARAMETER;
  }

  if (PayloadSize > 0xFFFFFFFFU - (uint32_t)sizeof(XFERLIST_ENTRY_HEADER) - 8U) {
    return SFI_STATUS_BUFFER_TOO_SMALL;
  }

  AlignedOffset    = SfiAlignUp32(Header->UsedSize, 8U);
  EntrySize        = (uint32_t)sizeof(XFERLIST_ENTRY_HEADER) + PayloadSize;
  AlignedEntrySize = SfiAlignUp32(EntrySize, 8U);

  if (AlignedOffset > Header->TotalSize ||
      AlignedEntrySize > Header->TotalSize - AlignedOffset) {
    return SFI_STATUS_TRANSFER_LIST_FULL;
  }

  Base = (uint8_t *)Header;
  if (AlignedOffset > Header->UsedSize) {
    SfiMemZero(Base + Header->UsedSize, AlignedOffset - Header->UsedSize);
  }

  Entry = (XFERLIST_ENTRY_HEADER *)(Base + AlignedOffset);
  XferListEntrySetTagID(Entry, TagID);
  Entry->HeaderSize = (uint8_t)sizeof(XFERLIST_ENTRY_HEADER);
  Entry->DataSize   = PayloadSize;

  SfiMemZero(
    Base + AlignedOffset + sizeof(XFERLIST_ENTRY_HEADER),
    AlignedEntrySize - (uint32_t)sizeof(XFERLIST_ENTRY_HEADER)
    );

  Header->UsedSize = AlignedOffset + AlignedEntrySize;
  XferListUpdateChecksum(Header);
  *PayloadOut = Base + AlignedOffset + sizeof(XFERLIST_ENTRY_HEADER);
  return SFI_SUCCESS;
}

SFIStatus
XferListAddResource (
  XFERLIST_HEADER        *Header,
  XFERLIST_RESOURCE_TYPE Type,
  uint64_t               PhysicalStart,
  uint64_t               ResourceLength,
  uint32_t               Attributes
  )
{
  XFERLIST_RESOURCE_DESCRIPTOR Desc;

  Desc.Type           = (uint32_t)Type;
  Desc.Attributes     = Attributes;
  Desc.PhysicalStart  = PhysicalStart;
  Desc.ResourceLength = ResourceLength;

  return XferListAppend(
    Header,
    XFERLIST_TAG_RESOURCE_DESCRIPTOR,
    &Desc,
    (uint32_t)sizeof(Desc)
    );
}

SFIStatus
XferListAddBootMode (
  XFERLIST_HEADER *Header,
  uint32_t        BootMode
  )
{
  XFERLIST_BOOT_MODE_DATA Data;

  Data.BootMode = BootMode;
  return XferListAppend(Header, XFERLIST_TAG_BOOT_MODE, &Data, (uint32_t)sizeof(Data));
}

SFIStatus
XferListAddLog (
  XFERLIST_HEADER *Header,
  uint32_t        Instance,
  const char      *Message
  )
{
  XFERLIST_LOG_HEADER LogHdr;
  uint32_t            MsgLen;

  if (Message == NULL) {
    return SFI_STATUS_INVALID_PARAMETER;
  }

  LogHdr.Instance = Instance;
  MsgLen = (uint32_t)SfiStrLen(Message) + 1U;
  return XferListAppendSplit(
    Header,
    XFERLIST_TAG_LOG,
    &LogHdr,
    (uint32_t)sizeof(LogHdr),
    Message,
    MsgLen
    );
}

SFIStatus
XferListIterInit (
  const XFERLIST_HEADER *Header,
  XFERLIST_ITERATOR     *Iter
  )
{
  if (Header == NULL || Iter == NULL) {
    return SFI_STATUS_INVALID_PARAMETER;
  }
  if (Header->Signature != XFERLIST_SIGNATURE ||
      Header->HeaderSize < sizeof(XFERLIST_HEADER) ||
      Header->UsedSize < Header->HeaderSize) {
    return SFI_STATUS_INVALID_FORMAT;
  }
  Iter->Header = Header;
  Iter->Offset = Header->HeaderSize;
  return SFI_SUCCESS;
}

bool
XferListIterNext (
  XFERLIST_ITERATOR *Iter,
  uint32_t          *TagIDOut,
  const void        **PayloadOut,
  uint32_t          *PayloadSizeOut
  )
{
  const XFERLIST_ENTRY_HEADER *Entry;
  uint32_t                    Step;

  if (Iter == NULL || Iter->Header == NULL) {
    return false;
  }

  if (Iter->Offset >= Iter->Header->UsedSize ||
      Iter->Header->UsedSize - Iter->Offset < sizeof(XFERLIST_ENTRY_HEADER)) {
    return false;
  }

  Entry = (const XFERLIST_ENTRY_HEADER *)((const uint8_t *)Iter->Header + Iter->Offset);
  if (Entry->HeaderSize < sizeof(XFERLIST_ENTRY_HEADER) ||
      Entry->HeaderSize > Iter->Header->UsedSize - Iter->Offset ||
      Entry->DataSize > Iter->Header->UsedSize - Iter->Offset - Entry->HeaderSize) {
    return false;
  }

  if (TagIDOut != NULL) {
    *TagIDOut = XferListEntryGetTagID(Entry);
  }
  if (PayloadOut != NULL) {
    *PayloadOut = (const uint8_t *)Entry + Entry->HeaderSize;
  }
  if (PayloadSizeOut != NULL) {
    *PayloadSizeOut = Entry->DataSize;
  }

  Step = SfiAlignUp32((uint32_t)Entry->HeaderSize + Entry->DataSize, 8U);
  if (Step == 0U || Step > Iter->Header->UsedSize - Iter->Offset) {
    Iter->Offset = Iter->Header->UsedSize;
  } else {
    Iter->Offset += Step;
  }
  return true;
}

SFIStatus
XferListFindFirst (
  const XFERLIST_HEADER *Header,
  uint32_t              TagID,
  const void            **PayloadOut,
  uint32_t              *PayloadSizeOut
  )
{
  XFERLIST_ITERATOR Iter;
  SFIStatus         Status;
  uint32_t          CurTag;
  const void        *CurPayload;
  uint32_t          CurSize;

  if (PayloadOut == NULL) {
    return SFI_STATUS_INVALID_PARAMETER;
  }

  Status = XferListIterInit(Header, &Iter);
  if (SFI_IS_ERROR(Status)) {
    return Status;
  }

  while (XferListIterNext(&Iter, &CurTag, &CurPayload, &CurSize)) {
    if (CurTag == TagID) {
      *PayloadOut = CurPayload;
      if (PayloadSizeOut != NULL) {
        *PayloadSizeOut = CurSize;
      }
      return SFI_SUCCESS;
    }
  }

  return SFI_STATUS_NOT_FOUND;
}
