/** @file
 *  Minimal ARMv7E-M (Cortex-M7) vector table, Reset_Handler, and semihosting exit.
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include <stdint.h>

extern uint32_t _estack;
extern uint32_t _sidata;
extern uint32_t _sdata;
extern uint32_t _edata;
extern uint32_t _sbss;
extern uint32_t _ebss;

extern int mc_main(void);

void Reset_Handler(void);
static void Default_Handler(void);

__attribute__((section(".isr_vector"), used))
const uint32_t g_vectors[16] = {
  (uint32_t)&_estack,
  (uint32_t)Reset_Handler,
  (uint32_t)Default_Handler,
  (uint32_t)Default_Handler,
  (uint32_t)Default_Handler,
  (uint32_t)Default_Handler,
  (uint32_t)Default_Handler,
  0U, 0U, 0U, 0U,
  (uint32_t)Default_Handler,
  (uint32_t)Default_Handler,
  0U,
  (uint32_t)Default_Handler,
  (uint32_t)Default_Handler
};

static void
SemihostExit (
  uint32_t StatusCode
  )
{
  register uint32_t R0 __asm__("r0") = 0x18U; /* SYS_EXIT */
  register uint32_t R1 __asm__("r1") = (StatusCode == 0U) ? 0x20026U : 0x20023U;

  __asm__ volatile ("bkpt 0xAB" : : "r"(R0), "r"(R1) : "memory");
  for (;;) {
    __asm__ volatile ("wfi");
  }
}

void
Reset_Handler (
  void
  )
{
  uint32_t *Src;
  uint32_t *Dst;
  int      Rc;

  Src = &_sidata;
  Dst = &_sdata;
  while (Dst < &_edata) {
    *Dst++ = *Src++;
  }

  Dst = &_sbss;
  while (Dst < &_ebss) {
    *Dst++ = 0U;
  }

  Rc = mc_main();
  SemihostExit((Rc == 0) ? 0U : 1U);
}

static void
Default_Handler (
  void
  )
{
  SemihostExit(1U);
}
