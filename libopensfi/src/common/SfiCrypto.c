/** @file
 *  Freestanding SHA-512 & RFC 8032 Ed25519 Signature Verification.
 *
 *  Curve25519 field arithmetic follows the public-domain TweetNaCl 16-limb
 *  representation (Bernstein et al.), adapted to strict C89 with zero libc
 *  dependencies and canonical scalar bounds checks per RFC 8032.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include <opensfi/OpenSfiCrypto.h>

#if defined(__GNUC__) || defined(__clang__)
#define SFI_NOINLINE __attribute__((__noinline__))
#else
#define SFI_NOINLINE
#endif
#include "SfiMem.h"

/* -------------------------------------------------------------------------
 * SHA-512 (FIPS 180-4)
 * ------------------------------------------------------------------------- */

static const uint64_t gSha512K[80] = {
  0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
  0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
  0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
  0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
  0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
  0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
  0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
  0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
  0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
  0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
  0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
  0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
  0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
  0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
  0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
  0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
  0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
  0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
  0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
  0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static uint64_t
Ror64 (
  uint64_t Val,
  unsigned Shift
  )
{
  return (Val >> Shift) | (Val << (64U - Shift));
}

static uint64_t
LoadBe64 (
  const uint8_t *P
  )
{
  return ((uint64_t)P[0] << 56) | ((uint64_t)P[1] << 48) |
         ((uint64_t)P[2] << 40) | ((uint64_t)P[3] << 32) |
         ((uint64_t)P[4] << 24) | ((uint64_t)P[5] << 16) |
         ((uint64_t)P[6] << 8)  | (uint64_t)P[7];
}

static void
StoreBe64 (
  uint8_t  *P,
  uint64_t Val
  )
{
  P[0] = (uint8_t)(Val >> 56);
  P[1] = (uint8_t)(Val >> 48);
  P[2] = (uint8_t)(Val >> 40);
  P[3] = (uint8_t)(Val >> 32);
  P[4] = (uint8_t)(Val >> 24);
  P[5] = (uint8_t)(Val >> 16);
  P[6] = (uint8_t)(Val >> 8);
  P[7] = (uint8_t)(Val);
}

static void
Sha512Compress (
  uint64_t      State[8],
  const uint8_t *Block
  )
{
  uint64_t W[80];
  uint64_t A;
  uint64_t B;
  uint64_t C;
  uint64_t D;
  uint64_t E;
  uint64_t F;
  uint64_t G;
  uint64_t H;
  unsigned I;

  for (I = 0U; I < 16U; I++) {
    W[I] = LoadBe64(Block + (I * 8U));
  }
  for (I = 16U; I < 80U; I++) {
    uint64_t S0;
    uint64_t S1;

    S0   = Ror64(W[I - 15U], 1U) ^ Ror64(W[I - 15U], 8U) ^ (W[I - 15U] >> 7);
    S1   = Ror64(W[I - 2U], 19U) ^ Ror64(W[I - 2U], 61U) ^ (W[I - 2U] >> 6);
    W[I] = W[I - 16U] + S0 + W[I - 7U] + S1;
  }

  A = State[0];
  B = State[1];
  C = State[2];
  D = State[3];
  E = State[4];
  F = State[5];
  G = State[6];
  H = State[7];

  for (I = 0U; I < 80U; I++) {
    uint64_t Sig1;
    uint64_t Ch;
    uint64_t T1;
    uint64_t Sig0;
    uint64_t Maj;
    uint64_t T2;

    Sig1 = Ror64(E, 14U) ^ Ror64(E, 18U) ^ Ror64(E, 41U);
    Ch   = (E & F) ^ ((~E) & G);
    T1   = H + Sig1 + Ch + gSha512K[I] + W[I];
    Sig0 = Ror64(A, 28U) ^ Ror64(A, 34U) ^ Ror64(A, 39U);
    Maj  = (A & B) ^ (A & C) ^ (B & C);
    T2   = Sig0 + Maj;

    H = G;
    G = F;
    F = E;
    E = D + T1;
    D = C;
    C = B;
    B = A;
    A = T1 + T2;
  }

  State[0] += A;
  State[1] += B;
  State[2] += C;
  State[3] += D;
  State[4] += E;
  State[5] += F;
  State[6] += G;
  State[7] += H;
}

void
OpenSfiSha512Init (
  OPENSFI_SHA512_CTX *Ctx
  )
{
  if (Ctx == NULL) {
    return;
  }
  SfiMemZero(Ctx, sizeof(*Ctx));
  Ctx->State[0] = 0x6a09e667f3bcc908ULL;
  Ctx->State[1] = 0xbb67ae8584caa73bULL;
  Ctx->State[2] = 0x3c6ef372fe94f82bULL;
  Ctx->State[3] = 0xa54ff53a5f1d36f1ULL;
  Ctx->State[4] = 0x510e527fade682d1ULL;
  Ctx->State[5] = 0x9b05688c2b3e6c1fULL;
  Ctx->State[6] = 0x1f83d9abfb41bd6bULL;
  Ctx->State[7] = 0x5be0cd19137e2179ULL;
}

void
OpenSfiSha512Update (
  OPENSFI_SHA512_CTX *Ctx,
  const uint8_t      *Data,
  size_t             Length
  )
{
  size_t Offset;

  if (Ctx == NULL || (Data == NULL && Length > 0U)) {
    return;
  }

  if (Ctx->TotalBytesLo + (uint64_t)Length < Ctx->TotalBytesLo) {
    Ctx->TotalBytesHi++;
  }
  Ctx->TotalBytesLo += (uint64_t)Length;

  Offset = 0U;
  if (Ctx->BufUsed > 0U) {
    size_t Need;

    Need = 128U - (size_t)Ctx->BufUsed;
    if (Length < Need) {
      SfiMemCopy(Ctx->Buffer + Ctx->BufUsed, Data, Length);
      Ctx->BufUsed += (uint32_t)Length;
      return;
    }
    SfiMemCopy(Ctx->Buffer + Ctx->BufUsed, Data, Need);
    Sha512Compress(Ctx->State, Ctx->Buffer);
    Ctx->BufUsed = 0U;
    Offset      += Need;
  }

  while (Length - Offset >= 128U) {
    Sha512Compress(Ctx->State, Data + Offset);
    Offset += 128U;
  }

  if (Length > Offset) {
    size_t Rem;

    Rem = Length - Offset;
    SfiMemCopy(Ctx->Buffer, Data + Offset, Rem);
    Ctx->BufUsed = (uint32_t)Rem;
  }
}

void
OpenSfiSha512Final (
  OPENSFI_SHA512_CTX *Ctx,
  uint8_t            DigestOut[OPENSFI_SHA512_DIGEST_SIZE]
  )
{
  uint64_t BitsHi;
  uint64_t BitsLo;
  unsigned I;

  if (Ctx == NULL || DigestOut == NULL) {
    return;
  }

  BitsLo = Ctx->TotalBytesLo << 3;
  BitsHi = (Ctx->TotalBytesHi << 3) | (Ctx->TotalBytesLo >> 61);

  Ctx->Buffer[Ctx->BufUsed++] = 0x80U;
  if (Ctx->BufUsed > 112U) {
    SfiMemZero(Ctx->Buffer + Ctx->BufUsed, 128U - (size_t)Ctx->BufUsed);
    Sha512Compress(Ctx->State, Ctx->Buffer);
    Ctx->BufUsed = 0U;
  }

  SfiMemZero(Ctx->Buffer + Ctx->BufUsed, 112U - (size_t)Ctx->BufUsed);
  StoreBe64(Ctx->Buffer + 112U, BitsHi);
  StoreBe64(Ctx->Buffer + 120U, BitsLo);
  Sha512Compress(Ctx->State, Ctx->Buffer);

  for (I = 0U; I < 8U; I++) {
    StoreBe64(DigestOut + (I * 8U), Ctx->State[I]);
  }
}

/* -------------------------------------------------------------------------
 * Ed25519 Verify-Only (RFC 8032 / GF(2^255 - 19))
 * ------------------------------------------------------------------------- */

typedef int64_t SFI_GF[16];

static const SFI_GF gGf0 = { 0 };
static const SFI_GF gGf1 = { 1 };
static const SFI_GF gEdD = {
  0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
  0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203
};
static const SFI_GF gEdD2 = {
  0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
  0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406
};
static const SFI_GF gEdX = {
  0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
  0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169
};
static const SFI_GF gEdY = {
  0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
  0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666
};
static const SFI_GF gEdI = {
  0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
  0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83
};

static const uint8_t gEdL[32] = {
  0xedU, 0xd3U, 0xf5U, 0x5cU, 0x1aU, 0x63U, 0x12U, 0x58U,
  0xd6U, 0x9cU, 0xf7U, 0xa2U, 0xdeU, 0xf9U, 0xdeU, 0x14U,
  0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
  0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x10U
};

static int
Verify32ConstTime (
  const uint8_t A[32],
  const uint8_t B[32]
  )
{
  uint32_t Diff;
  unsigned I;

  Diff = 0U;
  for (I = 0U; I < 32U; I++) {
    Diff |= (uint32_t)(A[I] ^ B[I]);
  }
  return (Diff == 0U) ? 0 : -1;
}

static void
Set25519 (
  SFI_GF       Out,
  const SFI_GF In
  )
{
  int I;

  for (I = 0; I < 16; I++) {
    Out[I] = In[I];
  }
}

static void
Car25519 (
  SFI_GF O
  )
{
  int     I;
  int64_t C;

  for (I = 0; I < 16; I++) {
    O[I] += (int64_t)(1LL << 16);
    C     = O[I] >> 16;
    O[(I + 1) * (I < 15)] += C - 1 + 37 * (C - 1) * (I == 15);
    O[I] -= C * (int64_t)(1LL << 16);
  }
}

static void
Sel25519 (
  SFI_GF P,
  SFI_GF Q,
  int    Swap
  )
{
  int64_t T;
  int64_t C;
  int     I;

  C = ~(int64_t)(Swap - 1);
  for (I = 0; I < 16; I++) {
    T    = C & (P[I] ^ Q[I]);
    P[I] ^= T;
    Q[I] ^= T;
  }
}

static void
Pack25519 (
  uint8_t      Out[32],
  const SFI_GF In
  )
{
  int    I;
  int    J;
  int    B;
  SFI_GF M;
  SFI_GF T;

  for (I = 0; I < 16; I++) {
    T[I] = In[I];
  }
  Car25519(T);
  Car25519(T);
  Car25519(T);
  for (J = 0; J < 2; J++) {
    M[0] = T[0] - 0xffed;
    for (I = 1; I < 15; I++) {
      M[I]     = T[I] - 0xffff - ((M[I - 1] >> 16) & 1);
      M[I - 1] &= 0xffff;
    }
    M[15] = T[15] - 0x7fff - ((M[14] >> 16) & 1);
    B     = (int)((M[15] >> 16) & 1);
    M[14] &= 0xffff;
    Sel25519(T, M, 1 - B);
  }
  for (I = 0; I < 16; I++) {
    Out[2 * I]     = (uint8_t)(T[I] & 0xff);
    Out[2 * I + 1] = (uint8_t)((T[I] >> 8) & 0xff);
  }
}

static int
Neq25519 (
  const SFI_GF A,
  const SFI_GF B
  )
{
  uint8_t C[32];
  uint8_t D[32];

  Pack25519(C, A);
  Pack25519(D, B);
  return Verify32ConstTime(C, D);
}

static uint8_t
Par25519 (
  const SFI_GF A
  )
{
  uint8_t D[32];

  Pack25519(D, A);
  return (uint8_t)(D[0] & 1U);
}

static void
Unpack25519 (
  SFI_GF        Out,
  const uint8_t In[32]
  )
{
  int I;

  for (I = 0; I < 16; I++) {
    Out[I] = (int64_t)In[2 * I] + ((int64_t)In[2 * I + 1] << 8);
  }
  Out[15] &= 0x7fff;
}

static void
GfAdd (
  SFI_GF       Out,
  const SFI_GF A,
  const SFI_GF B
  )
{
  int I;

  for (I = 0; I < 16; I++) {
    Out[I] = A[I] + B[I];
  }
}

static void
GfSub (
  SFI_GF       Out,
  const SFI_GF A,
  const SFI_GF B
  )
{
  int I;

  for (I = 0; I < 16; I++) {
    Out[I] = A[I] - B[I];
  }
}

static void
GfMul (
  SFI_GF       Out,
  const SFI_GF A,
  const SFI_GF B
  )
{
  int64_t T[31];
  int     I;
  int     J;

  for (I = 0; I < 31; I++) {
    T[I] = 0;
  }
  for (I = 0; I < 16; I++) {
    for (J = 0; J < 16; J++) {
      T[I + J] += A[I] * B[J];
    }
  }
  for (I = 0; I < 15; I++) {
    T[I] += 38 * T[I + 16];
  }
  for (I = 0; I < 16; I++) {
    Out[I] = T[I];
  }
  Car25519(Out);
  Car25519(Out);
}

static void
GfSq (
  SFI_GF       Out,
  const SFI_GF A
  )
{
  GfMul(Out, A, A);
}

static void
Inv25519 (
  SFI_GF       Out,
  const SFI_GF In
  )
{
  SFI_GF C;
  int    A;

  Set25519(C, In);
  for (A = 253; A >= 0; A--) {
    GfSq(C, C);
    if (A != 2 && A != 4) {
      GfMul(C, C, In);
    }
  }
  Set25519(Out, C);
}

static void
Pow2523 (
  SFI_GF       Out,
  const SFI_GF In
  )
{
  SFI_GF C;
  int    A;

  Set25519(C, In);
  for (A = 250; A >= 0; A--) {
    GfSq(C, C);
    if (A != 1) {
      GfMul(C, C, In);
    }
  }
  Set25519(Out, C);
}

static SFI_NOINLINE void
PointAdd (
  SFI_GF P[4],
  SFI_GF Q[4]
  )
{
  SFI_GF A;
  SFI_GF B;
  SFI_GF C;
  SFI_GF D;
  SFI_GF T;

  GfSub(A, P[1], P[0]);
  GfSub(T, Q[1], Q[0]);
  GfMul(A, A, T);
  GfAdd(B, P[0], P[1]);
  GfAdd(T, Q[0], Q[1]);
  GfMul(B, B, T);
  GfMul(C, P[3], Q[3]);
  GfMul(C, C, gEdD2);
  GfMul(D, P[2], Q[2]);
  GfAdd(D, D, D);

  /* E = B - A -> T, H = B + A -> B, F = D - C -> A, G = D + C -> D */
  GfSub(T, B, A);
  GfAdd(B, B, A);
  GfSub(A, D, C);
  GfAdd(D, D, C);

  GfMul(P[0], T, A);
  GfMul(P[1], B, D);
  GfMul(P[2], D, A);
  GfMul(P[3], T, B);
}

static void
PointCswap (
  SFI_GF P[4],
  SFI_GF Q[4],
  uint8_t Bit
  )
{
  int I;

  for (I = 0; I < 4; I++) {
    Sel25519(P[I], Q[I], (int)Bit);
  }
}

static SFI_NOINLINE void
PackPoint (
  uint8_t Out[32],
  SFI_GF  P[4]
  )
{
  SFI_GF Tx;
  SFI_GF Ty;
  SFI_GF Zi;

  Inv25519(Zi, P[2]);
  GfMul(Tx, P[0], Zi);
  GfMul(Ty, P[1], Zi);
  Pack25519(Out, Ty);
  Out[31] ^= (uint8_t)(Par25519(Tx) << 7);
}

static SFI_NOINLINE void
ScalarMult (
  SFI_GF        P[4],
  SFI_GF        Q[4],
  const uint8_t S[32]
  )
{
  int     I;
  uint8_t Bit;

  Set25519(P[0], gGf0);
  Set25519(P[1], gGf1);
  Set25519(P[2], gGf1);
  Set25519(P[3], gGf0);
  for (I = 255; I >= 0; --I) {
    Bit = (uint8_t)((S[I / 8] >> (I & 7)) & 1U);
    PointCswap(P, Q, Bit);
    PointAdd(Q, P);
    PointAdd(P, P);
    PointCswap(P, Q, Bit);
  }
}

static SFI_NOINLINE void
ScalarMultBase (
  SFI_GF        P[4],
  const uint8_t S[32]
  )
{
  SFI_GF Q[4];

  Set25519(Q[0], gEdX);
  Set25519(Q[1], gEdY);
  Set25519(Q[2], gGf1);
  GfMul(Q[3], gEdX, gEdY);
  ScalarMult(P, Q, S);
}

static void
ModL (
  uint8_t Out[32],
  int64_t X[64]
  )
{
  int64_t Carry;
  int     I;
  int     J;

  for (I = 63; I >= 32; --I) {
    Carry = 0;
    for (J = I - 32; J < I - 12; ++J) {
      X[J]  += Carry - 16 * X[I] * (int64_t)gEdL[J - (I - 32)];
      Carry  = (X[J] + 128) >> 8;
      X[J]  -= Carry * 256;
    }
    X[J] += Carry;
    X[I]  = 0;
  }
  Carry = 0;
  for (J = 0; J < 32; J++) {
    X[J]  += Carry - (X[31] >> 4) * (int64_t)gEdL[J];
    Carry  = X[J] >> 8;
    X[J]  &= 255;
  }
  for (J = 0; J < 32; J++) {
    X[J] -= Carry * (int64_t)gEdL[J];
  }
  for (I = 0; I < 32; I++) {
    X[I + 1] += X[I] >> 8;
    Out[I]    = (uint8_t)(X[I] & 255);
  }
}

static void
ReduceModL (
  uint8_t R[64]
  )
{
  int64_t X[64];
  int     I;

  for (I = 0; I < 64; I++) {
    X[I] = (int64_t)R[I];
  }
  SfiMemZero(R, 64U);
  ModL(R, X);
}

static bool
ScalarIsCanonical (
  const uint8_t S[32]
  )
{
  int I;

  for (I = 31; I >= 0; I--) {
    if (S[I] < gEdL[I]) {
      return true;
    }
    if (S[I] > gEdL[I]) {
      return false;
    }
  }
  return false; /* S == L is non-canonical */
}

static SFI_NOINLINE int
UnpackNeg (
  SFI_GF        R[4],
  const uint8_t P[32]
  )
{
  SFI_GF T;
  SFI_GF Chk;
  SFI_GF Num;
  SFI_GF Den;

  Set25519(R[2], gGf1);
  Unpack25519(R[1], P);
  GfSq(Num, R[1]);
  GfMul(Den, Num, gEdD);
  GfSub(Num, Num, R[2]);
  GfAdd(Den, R[2], Den);

  /* Compute Den^7 * Num using only T and Chk */
  GfSq(T, Den);         /* Den^2 */
  GfSq(Chk, T);         /* Den^4 */
  GfMul(T, Chk, T);     /* Den^6 */
  GfMul(T, T, Num);     /* Den^6 * Num */
  GfMul(T, T, Den);     /* Den^7 * Num */

  Pow2523(T, T);
  GfMul(T, T, Num);
  GfMul(T, T, Den);
  GfMul(T, T, Den);
  GfMul(R[0], T, Den);

  GfSq(Chk, R[0]);
  GfMul(Chk, Chk, Den);
  if (Neq25519(Chk, Num) != 0) {
    GfMul(R[0], R[0], gEdI);
  }

  GfSq(Chk, R[0]);
  GfMul(Chk, Chk, Den);
  if (Neq25519(Chk, Num) != 0) {
    return -1;
  }

  if (Par25519(R[0]) == (P[31] >> 7)) {
    GfSub(R[0], gGf0, R[0]);
  }

  GfMul(R[3], R[0], R[1]);
  return 0;
}

static SFI_NOINLINE void
ComputeEd25519Challenge (
  const uint8_t SigR[32],
  const uint8_t PubKey[32],
  const uint8_t *Part1,
  size_t        Part1Len,
  const uint8_t *Part2,
  size_t        Part2Len,
  uint8_t       H[64]
  )
{
  OPENSFI_SHA512_CTX Sha;

  OpenSfiSha512Init(&Sha);
  OpenSfiSha512Update(&Sha, SigR, 32U);
  OpenSfiSha512Update(&Sha, PubKey, 32U);
  if (Part1Len > 0U) {
    OpenSfiSha512Update(&Sha, Part1, Part1Len);
  }
  if (Part2Len > 0U) {
    OpenSfiSha512Update(&Sha, Part2, Part2Len);
  }
  OpenSfiSha512Final(&Sha, H);
  ReduceModL(H);
}

bool
OpenSfiEd25519VerifySplit (
  const uint8_t PubKey[OPENSFI_ED25519_PUBKEY_SIZE],
  const uint8_t Signature[OPENSFI_ED25519_SIG_SIZE],
  const uint8_t *Part1,
  size_t        Part1Len,
  const uint8_t *Part2,
  size_t        Part2Len
  )
{
  uint8_t H[64];
  uint8_t CheckR[32];
  SFI_GF  P[4];
  SFI_GF  Q[4];

  if (PubKey == NULL || Signature == NULL) {
    return false;
  }
  if ((Part1 == NULL && Part1Len > 0U) || (Part2 == NULL && Part2Len > 0U)) {
    return false;
  }

  /* RFC 8032 Section 5.1.7: reject non-canonical S >= L */
  if (!ScalarIsCanonical(Signature + 32U)) {
    return false;
  }

  if (UnpackNeg(Q, PubKey) != 0) {
    return false;
  }

  ComputeEd25519Challenge(Signature, PubKey, Part1, Part1Len, Part2, Part2Len, H);

  ScalarMult(P, Q, H);
  ScalarMultBase(Q, Signature + 32U);
  PointAdd(P, Q);
  PackPoint(CheckR, P);

  return (Verify32ConstTime(Signature, CheckR) == 0);
}

bool
OpenSfiEd25519Verify (
  const uint8_t PubKey[OPENSFI_ED25519_PUBKEY_SIZE],
  const uint8_t Signature[OPENSFI_ED25519_SIG_SIZE],
  const uint8_t *Message,
  size_t        MessageLen
  )
{
  return OpenSfiEd25519VerifySplit(PubKey, Signature, Message, MessageLen, NULL, 0U);
}
