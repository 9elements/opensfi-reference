/** @file
 *  Internal freestanding memory/string helpers (zero libc dependency).
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#ifndef OPENSFI_INTERNAL_MEM_H_
#define OPENSFI_INTERNAL_MEM_H_

#include <stddef.h>
#include <stdint.h>

static inline void
SfiMemCopy (
  void       *Dst,
  const void *Src,
  size_t     Len
  )
{
  uint8_t       *D;
  const uint8_t *S;
  size_t        Idx;

  D = (uint8_t *)Dst;
  S = (const uint8_t *)Src;
  for (Idx = 0; Idx < Len; Idx++) {
    D[Idx] = S[Idx];
  }
}

static inline void
SfiMemSet (
  void    *Dst,
  uint8_t Val,
  size_t  Len
  )
{
  uint8_t *D;
  size_t  Idx;

  D = (uint8_t *)Dst;
  for (Idx = 0; Idx < Len; Idx++) {
    D[Idx] = Val;
  }
}

static inline void
SfiMemZero (
  void   *Dst,
  size_t Len
  )
{
  SfiMemSet(Dst, 0U, Len);
}

static inline size_t
SfiStrLen (
  const char *Str
  )
{
  size_t Len;

  Len = 0;
  if (Str == NULL) {
    return 0;
  }
  while (Str[Len] != '\0') {
    Len++;
  }
  return Len;
}

static inline int
SfiStrCmp (
  const char *A,
  const char *B
  )
{
  if (A == NULL || B == NULL) {
    return (A == B) ? 0 : (A != NULL ? 1 : -1);
  }
  while (*A != '\0' && (*A == *B)) {
    A++;
    B++;
  }
  return (int)(unsigned char)(*A) - (int)(unsigned char)(*B);
}

static inline int
SfiStrnCmp (
  const char *A,
  const char *B,
  size_t     MaxLen
  )
{
  if (MaxLen == 0) {
    return 0;
  }
  if (A == NULL || B == NULL) {
    return (A == B) ? 0 : (A != NULL ? 1 : -1);
  }
  while (MaxLen > 0 && *A != '\0' && (*A == *B)) {
    MaxLen--;
    if (MaxLen == 0) {
      return 0;
    }
    A++;
    B++;
  }
  return (int)(unsigned char)(*A) - (int)(unsigned char)(*B);
}

static inline const char *
SfiStrStr (
  const char *Haystack,
  const char *Needle
  )
{
  size_t I;
  size_t J;

  if (Haystack == NULL || Needle == NULL) {
    return NULL;
  }
  if (Needle[0] == '\0') {
    return Haystack;
  }
  for (I = 0; Haystack[I] != '\0'; I++) {
    for (J = 0; Needle[J] != '\0'; J++) {
      if (Haystack[I + J] == '\0' || Haystack[I + J] != Needle[J]) {
        break;
      }
    }
    if (Needle[J] == '\0') {
      return &Haystack[I];
    }
  }
  return NULL;
}

static inline void
SfiStrnCopy (
  char       *Dst,
  const char *Src,
  size_t     DstSize
  )
{
  size_t Idx;

  if (Dst == NULL || DstSize == 0) {
    return;
  }
  if (Src == NULL) {
    Dst[0] = '\0';
    return;
  }
  for (Idx = 0; Idx + 1 < DstSize && Src[Idx] != '\0'; Idx++) {
    Dst[Idx] = Src[Idx];
  }
  for (; Idx < DstSize; Idx++) {
    Dst[Idx] = '\0';
  }
}

static inline uint32_t
SfiReadU32 (
  const void *Ptr
  )
{
  uint32_t Val;
  SfiMemCopy(&Val, Ptr, sizeof(Val));
  return Val;
}

static inline uint64_t
SfiReadU64 (
  const void *Ptr
  )
{
  uint64_t Val;
  SfiMemCopy(&Val, Ptr, sizeof(Val));
  return Val;
}

static inline uint32_t
SfiAlignUp32 (
  uint32_t Val,
  uint32_t Align
  )
{
  return (Val + Align - 1U) & ~(Align - 1U);
}

#endif /* OPENSFI_INTERNAL_MEM_H_ */
