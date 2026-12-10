/** @file
 *  openSFI FAS v0.5 Initialization Stages, Post-Init Ops, and Stage Manifest.
 *
 *  Normative alignment:
 *    - FAS v0.5 Chapter 9 (PEP -> OSIP.{MIP, ARP, PPI, OSL} -> PSP)
 *    - FAS v0.5 Chapter 10 (INIT_STAGES & Stage Execution Order Manifest)
 *
 *  Proposed v0.6 extension:
 *    - SFI_EXECUTION_PROFILE (Host-Orchestrated vs. Co-Processor / Pre-AP)
 *
 *  Copyright 2026 Google LLC
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#ifndef OPENSFI_STAGES_H_
#define OPENSFI_STAGES_H_

#include <stdint.h>

/**
 * FAS v0.5 Chapter 10 Enumerated Initialization Stage Identifiers.
 * Numeric values are identifiers only; execution order is governed strictly
 * by the SoC Stage Execution Order Manifest.
 */
typedef enum {
  SFI_INIT_STAGE_LIB_INIT          = 0,  /* Optional sizing/metadata query */
  SFI_STAGE_MEM_INIT               = 1,  /* OSIP.MIP: Complete DRAM & map  */
  SFI_STAGE_SI_RECONFIG            = 2,  /* OSIP.ARP: Iterative IO/PCI cfg */
  SFI_STAGE_RESET_REQUEST          = 3,  /* OSIP.ARP: Conditional reset    */
  SFI_STAGE_POST_PCI_INIT          = 4,  /* OSIP.PPI: Post-PCI silicon cfg */
  SFI_STAGE_PREPARE_FOR_OS_HANDOFF = 5,  /* OSIP.OSL: Final silicon prep   */
  SFI_STAGE_EXIT_HOST_FW           = 6,  /* OSIP.OSL: Firmware exit/lock   */
  SFI_STAGE_MAX
} INIT_STAGES;

/**
 * Post-Silicon Initialization Operations for ExecutePostSiliconInitOp().
 */
typedef enum {
  SFI_POST_INIT_OP_RESERVED        = 0,
  SFI_POST_INIT_OP_SMM_LOCK        = 1,
  SFI_POST_INIT_OP_END_OF_POST     = 2,
  SFI_POST_INIT_OP_TELEMETRY_SYNC  = 3,
  SFI_POST_INIT_OP_LOCKDOWN        = 4,
  SFI_POST_INIT_OP_MAX
} POST_INIT_OPS;

/**
 * Proposed v0.6 Extension: Silicon Execution Profile.
 * Distinguishes traditional host-orchestrated silicon init from disaggregated
 * hyperscale SoCs where an SCP/MC executes early stages prior to AP reset.
 */
typedef enum {
  SFI_EXEC_PROFILE_HOST_ORCHESTRATED  = 0,
  SFI_EXEC_PROFILE_COPROCESSOR_PRE_AP = 1
} SFI_EXECUTION_PROFILE;

#define SFI_MANIFEST_VERSION_1       0x00010000U
#define SFI_STAGE_FLAG_OPTIONAL      (1U << 0)
#define SFI_STAGE_FLAG_ITERATIVE     (1U << 1)
#define SFI_STAGE_FLAG_PRE_COMPLETED (1U << 2) /* Completed in PEP by SCP/MC */

typedef struct {
  uint32_t    StageID;
  uint32_t    Flags;
  const char  *StageName;
} SFI_STAGE_ENTRY;

typedef struct {
  uint32_t               ManifestVersion;
  uint32_t               ExecutionProfile;
  const char             *TargetName;
  uint32_t               StageCount;
  const SFI_STAGE_ENTRY  *Stages;
} SFI_STAGE_MANIFEST;

#endif /* OPENSFI_STAGES_H_ */
