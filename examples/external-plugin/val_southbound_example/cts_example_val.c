/** @file
 *  Runs the upstream 16-test openSFI FAS v0.5 CTS against the external
 *  out-of-tree Southbound Adapter VAL.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include "CtsV05.h"
#include "ExampleSouthboundVal.h"
#include <string.h>

static uint32_t gMockSocId = 0x0C5F0001U;

static uint32_t
ReadMockSocId (
  void
  )
{
  return gMockSocId;
}

static void
SetExampleSocMode (
  bool SupportedSoc
  )
{
  gMockSocId = SupportedSoc ? 0x0C5F0001U : 0xDEADBEEFU;
  ExampleValSetTestSocIdHook(ReadMockSocId);
}

int
main (
  void
  )
{
  uint8_t                 ValidWire[128];
  UPCI_WIRE_HEADER        Hdr;
  UPCI_WIRE_TAG_HEADER    Tag;
  UPCI_WIRE_PLATFORM_META Meta;
  size_t                  Off;

  memset(ValidWire, 0, sizeof(ValidWire));
  memset(&Meta, 0, sizeof(Meta));
  Meta.BoardRevision = 1U;
  Meta.SocketCount   = 1U;
  memcpy(Meta.BoardName, "external-crb-eval", 18U);
  memcpy(Meta.ChassisType, "2U", 3U);

  Off          = sizeof(UPCI_WIRE_HEADER);
  Tag.TagID    = UPCI_WIRE_TAG_PLATFORM_META;
  Tag.Reserved = 0U;
  Tag.Length   = (uint32_t)sizeof(Meta);
  memcpy(ValidWire + Off, &Tag, sizeof(Tag)); Off += sizeof(Tag);
  memcpy(ValidWire + Off, &Meta, sizeof(Meta)); Off += sizeof(Meta);

  memset(&Hdr, 0, sizeof(Hdr));
  Hdr.Magic       = UPCI_WIRE_MAGIC;
  Hdr.Version     = UPCI_WIRE_VERSION_2;
  Hdr.TotalLength = (uint32_t)Off;
  Hdr.TagCount    = 1U;
  Hdr.Crc32       = UpciWireCalculateCrc32(ValidWire + sizeof(Hdr), Off - sizeof(Hdr));
  memcpy(ValidWire, &Hdr, sizeof(Hdr));

  ExampleValSetStaticPolicy(ValidWire, Off);
  return RunOpenSfiCtsV05("External-Southbound-VAL", SetExampleSocMode);
}
