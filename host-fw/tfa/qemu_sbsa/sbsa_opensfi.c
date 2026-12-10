/*
 * openSFI FAS v0.5 BL2 Pre-AP Integration for QEMU ARM64 SBSA.
 *
 * Executes QemuSbsaVal ONCE in TF-A BL2 (Co-Processor / Pre-AP profile),
 * translating QEMU's early DTB + compiled UPCI policy into normative
 * Firmware Handoff v2 openSFI Transfer Entries (0x1000-0x1FFF) inside bl2_tl.
 *
 * Copyright 2026 Google LLC
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include <stdint.h>
#include <string.h>

#include <arch_helpers.h>
#include <common/debug.h>
#include <common/fdt_wrappers.h>
#include <libfdt.h>
#include <platform_def.h>
#include <transfer_list.h>

#include <opensfi/OpenSfi.h>
#include <QemuSbsaVal.h>
#include <UpciStaticBlob_qemu_sbsa_server.h>

#define SBSA_BL2_ECAM_BASE    0xF0000000ULL
#define SBSA_BL2_ECAM_SIZE    0x10000000ULL
#define SBSA_BL2_MAX_MEMNODES 16U
#define SBSA_POLICY_FLASH_OFF 0x0FF00000ULL
#define SBSA_POLICY_MAX_SIZE  0x00010000U

struct sbsa_mem_node {
	uint32_t node_id;
	uint64_t base;
	uint64_t size;
};

static uint64_t bl2_elapsed_us(uint64_t start_cnt)
{
	uint64_t end_cnt;
	uint64_t freq;
	uint64_t delta;

	end_cnt = read_cntpct_el0();
	freq = read_cntfrq_el0();
	if (freq == 0ULL) {
		return 0ULL;
	}
	delta = (end_cnt >= start_cnt) ? (end_cnt - start_cnt) : 0ULL;
	return (delta * 1000000ULL) / freq;
}

static uint32_t parse_qemu_sbsa_dtb(void *dtb,
				    QEMU_SBSA_HW_FACTS *facts,
				    struct sbsa_mem_node *mem_nodes,
				    uint32_t max_mem_nodes)
{
	int node;
	int prev;
	int len;
	int err;
	uint32_t cpu;
	uint32_t mem_count;
	uintptr_t reg_val;
	const fdt32_t *prop;
	const char *type;

	memset(facts, 0, sizeof(*facts));
	mem_count = 0U;

	facts->PcieEcamBase   = SBSA_BL2_ECAM_BASE;
	facts->PcieEcamSize   = SBSA_BL2_ECAM_SIZE;
	facts->PcieMmio32Base = SBSA_PCIE_MMIO_BASE;
	facts->PcieMmio32Size = SBSA_PCIE_MMIO_SIZE;
	facts->PcieMmio64Base = SBSA_PCIE_MMIO_HIGH_BASE;
	facts->PcieMmio64Size = SBSA_PCIE_MMIO_HIGH_SIZE;

	if (dtb == NULL || fdt_check_header(dtb) != 0) {
		ERROR("[openSFI-BL2] Invalid DTB at %p\n", dtb);
		return 0U;
	}

	node = fdt_path_offset(dtb, "/");
	if (node >= 0) {
		facts->PlatformVerMajor =
			fdt_read_uint32_default(dtb, node, "machine-version-major", 0U);
		facts->PlatformVerMinor =
			fdt_read_uint32_default(dtb, node, "machine-version-minor", 0U);
	}

	node = fdt_path_offset(dtb, "/intc");
	if (node >= 0) {
		reg_val = 0U;
		err = fdt_get_reg_props_by_index(dtb, node, 0, &reg_val, NULL);
		if (err == 0) {
			facts->GicDistBase = (uint64_t)reg_val;
		}
		reg_val = 0U;
		err = fdt_get_reg_props_by_index(dtb, node, 1, &reg_val, NULL);
		if (err == 0) {
			facts->GicRedistBase = (uint64_t)reg_val;
		}
	}

	node = fdt_path_offset(dtb, "/intc/its");
	if (node >= 0) {
		reg_val = 0U;
		err = fdt_get_reg_props_by_index(dtb, node, 0, &reg_val, NULL);
		if (err == 0) {
			facts->GicItsBase = (uint64_t)reg_val;
		}
	}

	node = fdt_path_offset(dtb, "/cpus/topology");
	if (node >= 0) {
		facts->Sockets  = fdt_read_uint32_default(dtb, node, "sockets", 1U);
		facts->Clusters = fdt_read_uint32_default(dtb, node, "clusters", 1U);
		facts->Cores    = fdt_read_uint32_default(dtb, node, "cores", 1U);
		facts->Threads  = fdt_read_uint32_default(dtb, node, "threads", 1U);
	}

	cpu = 0U;
	node = fdt_path_offset(dtb, "/cpus/cpu@0");
	while (node > 0 && cpu < 64U) {
		if (fdt_getprop(dtb, node, "reg", NULL) != NULL) {
			reg_val = 0U;
			if (fdt_get_reg_props_by_index(dtb, node, 0, &reg_val, NULL) == 0) {
				facts->CpuMpidr[cpu] = (uint64_t)reg_val;
			}
			facts->CpuNodeID[cpu] =
				fdt_read_uint32_default(dtb, node, "numa-node-id", 0U);
			cpu++;
		}
		prev = node;
		node = fdt_next_subnode(dtb, prev);
	}
	facts->NumCpus = cpu;

	for (prev = 0; ; prev = node) {
		node = fdt_next_node(dtb, prev, NULL);
		if (node < 0) {
			break;
		}
		type = fdt_getprop(dtb, node, "device_type", &len);
		if (type != NULL && len >= 6 && strncmp(type, "memory", 6) == 0) {
			prop = fdt_getprop(dtb, node, "reg", &len);
			if (prop != NULL && len == (int)(2U * sizeof(uint64_t)) &&
			    mem_count < max_mem_nodes) {
				uint64_t hi;
				uint64_t lo;
				uint64_t base;
				uint64_t size;

				hi = (uint64_t)fdt32_to_cpu(prop[0]);
				lo = (uint64_t)fdt32_to_cpu(prop[1]);
				base = (hi << 32) | lo;

				hi = (uint64_t)fdt32_to_cpu(prop[2]);
				lo = (uint64_t)fdt32_to_cpu(prop[3]);
				size = (hi << 32) | lo;

				mem_nodes[mem_count].node_id =
					fdt_read_uint32_default(dtb, node, "numa-node-id", 0U);
				mem_nodes[mem_count].base = base;
				mem_nodes[mem_count].size = size;
				mem_count++;
			}
		}
	}

	if (mem_count > 1U) {
		uint32_t a;
		uint32_t b;

		for (a = 0U; a < mem_count; a++) {
			for (b = a + 1U; b < mem_count; b++) {
				if (mem_nodes[b].node_id < mem_nodes[a].node_id ||
				    (mem_nodes[b].node_id == mem_nodes[a].node_id &&
				     mem_nodes[b].base < mem_nodes[a].base)) {
					struct sbsa_mem_node tmp;

					tmp = mem_nodes[a];
					mem_nodes[a] = mem_nodes[b];
					mem_nodes[b] = tmp;
				}
			}
		}
	}

	if (mem_count > 0U) {
		facts->RamBase   = mem_nodes[0].base;
		facts->RamSize   = mem_nodes[0].size;
		facts->RamNodeID = mem_nodes[0].node_id;
	}

	return mem_count;
}

static void bl2_append_telemetry(XFERLIST_HEADER *tl,
				 uint32_t stage_id,
				 SFIStatus status,
				 uint64_t duration_us,
				 uint32_t out_flags)
{
	XFERLIST_STAGE_TELEMETRY_DESC desc;

	memset(&desc, 0, sizeof(desc));
	desc.StageID               = stage_id;
	desc.Iteration             = 0U;
	desc.Status                = status;
	desc.DurationUs            = duration_us;
	desc.OutputFlags           = out_flags;
	desc.TransferListUsedBytes = tl->UsedSize;

	(void)XferListAppend(tl, XFERLIST_TAG_STAGE_TELEMETRY,
			     &desc, (uint32_t)sizeof(desc));
}

void sbsa_opensfi_bl2_init(struct transfer_list_header *bl2_tl, void *dtb)
{
	static QEMU_SBSA_HW_FACTS hw_facts;
	static struct sbsa_mem_node mem_nodes[SBSA_BL2_MAX_MEMNODES];
	SFI_INPUT_ENVELOPE in_env;
	SFI_OUTPUT_ENVELOPE out_env;
	XFERLIST_HEADER *sfi_tl;
	SFIStatus status;
	uint32_t mem_count;
	uint32_t idx;
	uint64_t t0;
	uint64_t us;

	if (bl2_tl == NULL) {
		ERROR("[openSFI-BL2] Transfer List is NULL\n");
		return;
	}

	mem_count = parse_qemu_sbsa_dtb(dtb, &hw_facts, mem_nodes,
					SBSA_BL2_MAX_MEMNODES);

	QemuSbsaValSetContext(&hw_facts,
			      gUpciStaticBlob_qemu_sbsa_server,
			      UPCI_STATIC_BLOB_QEMU_SBSA_SERVER_SIZE);

	sfi_tl = (XFERLIST_HEADER *)(void *)bl2_tl;

	memset(&in_env, 0, sizeof(in_env));
	memset(&out_env, 0, sizeof(out_env));
	in_env.StructVersion  = SFI_ENVELOPE_VERSION_1;
	in_env.TotalSize      = (uint32_t)sizeof(in_env);
	in_env.OutputCapacity = (uint32_t)sizeof(out_env);
	in_env.Flags          = SFI_INPUT_FLAG_ALLOW_FALLBACK;

	/* Probe RoT/BMC policy staging window at flash1 + 255 MiB (0x1FF00000). */
	{
		const uint8_t *staged;
		uint32_t magic;

		staged = (const uint8_t *)(uintptr_t)(QEMU_FLASH1_BASE + SBSA_POLICY_FLASH_OFF);
		memcpy(&magic, staged, sizeof(magic));
		if (magic == UPCI_SIGNED_MAGIC || magic == UPCI_WIRE_MAGIC) {
			in_env.PayloadFormat = SFI_PAYLOAD_FORMAT_UPCI_WIRE;
			in_env.PayloadAddr   = (uint64_t)(uintptr_t)staged;
			in_env.PayloadSize   = SBSA_POLICY_MAX_SIZE;
			NOTICE("[openSFI-BL2] Detected staged UPCI policy at 0x%llx (magic=0x%08x)\n",
			       (unsigned long long)in_env.PayloadAddr, magic);
		}
	}

	out_env.TransferListAddr = (uint64_t)(uintptr_t)sfi_tl;
	out_env.TransferListSize = bl2_tl->max_size;

	t0 = read_cntpct_el0();
	status = InitializeSilicon(&in_env, &out_env, SFI_INIT_STAGE_LIB_INIT);
	us = bl2_elapsed_us(t0);
	if (SFI_IS_ERROR(status)) {
		ERROR("[openSFI-BL2] LIB_INIT failed: 0x%llx\n",
		      (unsigned long long)status);
		return;
	}
	bl2_append_telemetry(sfi_tl, SFI_INIT_STAGE_LIB_INIT, status, us, out_env.Flags);

	t0 = read_cntpct_el0();
	status = InitializeSilicon(&in_env, &out_env, SFI_STAGE_MEM_INIT);
	us = bl2_elapsed_us(t0);
	if (SFI_IS_ERROR(status)) {
		ERROR("[openSFI-BL2] OSIP.MIP (MEM_INIT) failed: 0x%llx\n",
		      (unsigned long long)status);
		return;
	}
	bl2_append_telemetry(sfi_tl, SFI_STAGE_MEM_INIT, status, us, out_env.Flags);

	/* Append any additional NUMA memory nodes beyond node 0 */
	for (idx = 1U; idx < mem_count; idx++) {
		XFERLIST_NUMA_AFFINITY_DESC numa;

		(void)XferListAddResource(sfi_tl, XferResourceSystemMemory,
					  mem_nodes[idx].base,
					  mem_nodes[idx].size, 0x07U);
		memset(&numa, 0, sizeof(numa));
		numa.DomainType      = XFERLIST_NUMA_DOMAIN_MEMORY;
		numa.ProximityDomain = mem_nodes[idx].node_id;
		numa.BaseAddress     = mem_nodes[idx].base;
		numa.Length          = mem_nodes[idx].size;
		numa.Flags           = 1U;
		(void)XferListAppend(sfi_tl, XFERLIST_TAG_NUMA_AFFINITY,
				     &numa, (uint32_t)sizeof(numa));
	}

	t0 = read_cntpct_el0();
	status = InitializeSilicon(&in_env, &out_env, SFI_STAGE_SI_RECONFIG);
	us = bl2_elapsed_us(t0);
	if (SFI_IS_ERROR(status)) {
		ERROR("[openSFI-BL2] OSIP.ARP (SI_RECONFIG) failed: 0x%llx\n",
		      (unsigned long long)status);
		return;
	}
	bl2_append_telemetry(sfi_tl, SFI_STAGE_SI_RECONFIG, status, us, out_env.Flags);

	transfer_list_update_checksum(bl2_tl);

	NOTICE("[openSFI-BL2] Pre-AP handoff staged: CPUs=%u RAM=0x%llx (%llu MiB) "
	       "GICD=0x%llx TL=%u/%u B csum=0x%02x\n",
	       hw_facts.NumCpus,
	       (unsigned long long)hw_facts.RamBase,
	       (unsigned long long)(hw_facts.RamSize / (1024ULL * 1024ULL)),
	       (unsigned long long)hw_facts.GicDistBase,
	       bl2_tl->size,
	       bl2_tl->max_size,
	       bl2_tl->checksum);
}
