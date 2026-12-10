// Copyright 2026 Google LLC
// SPDX-License-Identifier: BSD-2-Clause-Patent
/*
 * openSFI FAS v0.5 Host Firmware Integration for U-Boot (ARM64 qemu-arm-sbsa).
 *
 * Consumes the Firmware Handoff v2 (0x4A0FB10B) Transfer List staged by TF-A
 * BL2 (eliminating legacy SiP SMCs), executes remaining Stage Sequence
 * Manifest phases via QemuSbsaVal, installs ready SMBIOS Type 17 + synthesized
 * SMBIOS Type 9 records, and publishes ready ACPI tables (CEDT).
 */

#include <acpi/acpi_table.h>
#include <asm/acpi_table.h>
#include <log.h>
#include <stdio.h>
#include <string.h>

#include <opensfi/OpenSfi.h>
#include <opensfi/OpenSfiSmbiosAcpi.h>
#include <QemuSbsaVal.h>

#define SBSA_FALLBACK_NS_HANDOFF_BASE  0x1001fff8000ULL
#define SBSA_HANDOFF_MAX_SIZE          0x8000U
#define SBSA_BOOT_ARGS_DRAM_ADDR       0x100000fe000ULL

/* Stored in .data (not .bss) because opensfi_uboot_get_tl() runs in board_init_f
 * before U-Boot clears .bss. */
static unsigned int __section(".data") g_uboot_stages_done = 0U;

static const char *ub_tag_ns(uint32_t tag_id)
{
	if (tag_id < XFERLIST_TAG_OPENSFI_MIN)
		return "ArmFH";
	if (tag_id <= XFERLIST_TAG_OPENSFI_MAX)
		return "openSFI";
	if (tag_id >= XFERLIST_TAG_VENDOR_MIN && tag_id <= XFERLIST_TAG_VENDOR_MAX)
		return "Vendor";
	return "Other";
}

static const char *ub_tag_name(uint32_t tag_id)
{
	switch (tag_id) {
	case XFERLIST_TAG_EMPTY:                return "EMPTY";
	case XFERLIST_TAG_FDT:                  return "FDT";
	case XFERLIST_TAG_ACPI_TABLE_AGGREGATE: return "ACPI_TABLE_AGGREGATE";
	case XFERLIST_TAG_BOOT_MODE:            return "BOOT_MODE";
	case XFERLIST_TAG_LOG:                  return "LOG";
	case XFERLIST_TAG_RESOURCE_DESCRIPTOR:  return "RESOURCE_DESCRIPTOR";
	case XFERLIST_TAG_SMBIOS_RECORD:        return "SMBIOS_RECORD";
	case XFERLIST_TAG_CPU_TOPOLOGY:         return "CPU_TOPOLOGY";
	case XFERLIST_TAG_INTERRUPT_CTRL:       return "INTERRUPT_CTRL";
	case XFERLIST_TAG_PCIE_TOPOLOGY:        return "PCIE_TOPOLOGY";
	case XFERLIST_TAG_NUMA_AFFINITY:        return "NUMA_AFFINITY";
	case XFERLIST_TAG_UPCI_PROVENANCE:      return "UPCI_PROVENANCE";
	case XFERLIST_TAG_STAGE_TELEMETRY:      return "STAGE_TELEMETRY";
	default:                                return "CUSTOM_TAG";
	}
}

static const char *ub_upci_source(uint32_t src)
{
	switch (src) {
	case XFERLIST_UPCI_SOURCE_STATIC_FALLBACK:   return "STATIC_FALLBACK";
	case XFERLIST_UPCI_SOURCE_DYNAMIC_WIRE:      return "DYNAMIC_WIRE";
	case XFERLIST_UPCI_SOURCE_DEGRADED_FALLBACK: return "DEGRADED_FALLBACK";
	default:                                     return "NONE";
	}
}

static uint8_t ub_sum8(const uint8_t *buf, uint32_t len)
{
	uint8_t sum;
	uint32_t i;

	sum = 0U;
	for (i = 0U; i < len; i++)
		sum = (uint8_t)(sum + buf[i]);
	return sum;
}

XFERLIST_HEADER *opensfi_uboot_get_tl(void)
{
	const volatile uint64_t *boot_args;
	uint64_t saved_tl;
	XFERLIST_HEADER *cand;

	boot_args = (const volatile uint64_t *)(uintptr_t)SBSA_BOOT_ARGS_DRAM_ADDR;
	saved_tl = boot_args[3];
	if (saved_tl >= 0x10000000000ULL && saved_tl < 0x10080000000ULL) {
		cand = (XFERLIST_HEADER *)(uintptr_t)saved_tl;
		if (XferListValidate(cand, SBSA_HANDOFF_MAX_SIZE) == SFI_SUCCESS)
			return cand;
	}

	cand = (XFERLIST_HEADER *)(uintptr_t)SBSA_FALLBACK_NS_HANDOFF_BASE;
	if (XferListValidate(cand, SBSA_HANDOFF_MAX_SIZE) == SFI_SUCCESS)
		return cand;

	return NULL;
}

int opensfi_uboot_get_mpidr(unsigned long id, u64 *mpidr)
{
	const XFERLIST_HEADER *tl;
	const void *ptr;
	uint32_t size;
	XFERLIST_CPU_TOPOLOGY_HEADER hdr;
	XFERLIST_CPU_CORE_ENTRY core;

	tl = opensfi_uboot_get_tl();
	if (tl == NULL)
		return -1;

	ptr = NULL;
	size = 0U;
	if (XferListFindFirst(tl, XFERLIST_TAG_CPU_TOPOLOGY, &ptr, &size) != SFI_SUCCESS ||
	    size < sizeof(hdr))
		return -1;

	memcpy(&hdr, ptr, sizeof(hdr));
	if (id >= hdr.NumCpus ||
	    sizeof(hdr) + (id + 1U) * sizeof(core) > size)
		return -1;

	memcpy(&core, (const uint8_t *)ptr + sizeof(hdr) + id * sizeof(core), sizeof(core));
	*mpidr = core.HardwareID;
	return 0;
}

int opensfi_uboot_get_gic(u64 *dist, u64 *redist, u64 *its)
{
	const XFERLIST_HEADER *tl;
	const void *ptr;
	uint32_t size;
	XFERLIST_INTERRUPT_CTRL_DESC intc;

	tl = opensfi_uboot_get_tl();
	if (tl == NULL)
		return -1;

	ptr = NULL;
	size = 0U;
	if (XferListFindFirst(tl, XFERLIST_TAG_INTERRUPT_CTRL, &ptr, &size) != SFI_SUCCESS ||
	    size < sizeof(intc))
		return -1;

	memcpy(&intc, ptr, sizeof(intc));
	if (intc.ControllerType != XFERLIST_INTC_TYPE_GICV3)
		return -1;

	if (dist != NULL && intc.BaseAddr0 != 0ULL)
		*dist = intc.BaseAddr0;
	if (redist != NULL && intc.BaseAddr1 != 0ULL)
		*redist = intc.BaseAddr1;
	if (its != NULL)
		*its = intc.BaseAddr2;
	return 0;
}

void opensfi_uboot_run_stages(void)
{
	XFERLIST_HEADER *tl;
	const SFI_STAGE_MANIFEST *manifest;
	SFI_INPUT_ENVELOPE in_env;
	SFI_OUTPUT_ENVELOPE out_env;
	XFERLIST_ITERATOR iter;
	uint32_t tag_id;
	const void *payload;
	uint32_t payload_size;
	uint32_t i;
	SFIStatus st;

	if (g_uboot_stages_done != 0U)
		return;
	g_uboot_stages_done = 1U;

	tl = opensfi_uboot_get_tl();
	if (tl == NULL) {
		printf("[openSFI-UBoot] No Firmware Handoff Transfer List found\n");
		return;
	}

	manifest = GetSiliconStageManifest();
	memset(&in_env, 0, sizeof(in_env));
	memset(&out_env, 0, sizeof(out_env));
	in_env.StructVersion  = SFI_ENVELOPE_VERSION_1;
	in_env.TotalSize      = (uint32_t)sizeof(in_env);
	in_env.OutputCapacity = (uint32_t)sizeof(out_env);
	out_env.TransferListAddr = (uint64_t)(uintptr_t)tl;
	out_env.TransferListSize = tl->TotalSize;

	/* Execute host-side openSFI manifest stages not pre-completed in TF-A BL2 */
	if (manifest != NULL) {
		for (i = 0U; i < manifest->StageCount; i++) {
			const SFI_STAGE_ENTRY *ent = &manifest->Stages[i];

			if ((ent->Flags & SFI_STAGE_FLAG_PRE_COMPLETED) != 0U) {
				printf("[openSFI-UBoot] Stage %u (%s): PRE-COMPLETED in PEP/TF-A (skipped)\n",
				       ent->StageID, ent->StageName);
				continue;
			}
			if (ent->StageID == SFI_STAGE_POST_PCI_INIT) {
				st = InitializeSilicon(&in_env, &out_env, ent->StageID);
				printf("[openSFI-UBoot] Stage %u (%s): status=0x%llx\n",
				       ent->StageID, ent->StageName, (unsigned long long)st);
			}
		}
	}

	printf("\n==================== [openSFI-UBoot] TRANSFER LIST AUDIT ====================\n");
	printf("  HostFW=U-Boot  Target=%s  Sig=0x%08x  Ver=%u  Used=%u/%u B  Checksum=0x%02x (VALID)\n",
	       (manifest && manifest->TargetName) ? manifest->TargetName : "unknown",
	       tl->Signature, tl->Version, tl->UsedSize, tl->TotalSize, tl->Checksum);
	printf("  Idx  TagID   Namespace  Name                    Bytes\n");
	printf("  ---  ------  ---------  ----------------------  -----\n");

	i = 0U;
	if (XferListIterInit(tl, &iter) == SFI_SUCCESS) {
		while (XferListIterNext(&iter, &tag_id, &payload, &payload_size)) {
			printf("  %3u  0x%04x  %-9s  %-22s  %5u\n",
			       i, tag_id, ub_tag_ns(tag_id), ub_tag_name(tag_id), payload_size);
			i++;
		}
	}

	if (XferListIterInit(tl, &iter) == SFI_SUCCESS) {
		while (XferListIterNext(&iter, &tag_id, &payload, &payload_size)) {
			if (tag_id == XFERLIST_TAG_UPCI_PROVENANCE &&
			    payload_size >= sizeof(XFERLIST_UPCI_PROVENANCE_DESC)) {
				XFERLIST_UPCI_PROVENANCE_DESC prov;
				const char *rej;
				uint32_t key_id;
				uint32_t rb_floor;

				memcpy(&prov, payload, sizeof(prov));
				rej = "";
				if ((prov.Flags & XFERLIST_UPCI_FLAG_ROLLBACK_REJECT) != 0U)
					rej = " reject=ROLLBACK";
				else if ((prov.Flags & XFERLIST_UPCI_FLAG_REVOKED_KEY_REJECT) != 0U)
					rej = " reject=REVOKED_KEY";
				else if ((prov.Flags & XFERLIST_UPCI_FLAG_UNKNOWN_KEY_REJECT) != 0U)
					rej = " reject=UNKNOWN_KEY";
				else if ((prov.Flags & XFERLIST_UPCI_FLAG_UNSIGNED_REJECT) != 0U)
					rej = " reject=UNSIGNED";
				else if ((prov.Flags & XFERLIST_UPCI_FLAG_BAD_SIG_REJECT) != 0U)
					rej = " reject=BAD_SIG";
				key_id   = (prov.Flags & XFERLIST_UPCI_KEY_ID_MASK) >> XFERLIST_UPCI_KEY_ID_SHIFT;
				rb_floor = (prov.Flags & XFERLIST_UPCI_RB_FLOOR_MASK) >> XFERLIST_UPCI_RB_FLOOR_SHIFT;
				printf("[openSFI-UBoot] UPCI Provenance: source=%s board=%s schema=0x%08x wire_bytes=%u tags=%u crc32=0x%08x auth=%s tier=%s%s",
				       ub_upci_source(prov.PolicySource), prov.BoardName,
				       prov.SchemaVersion, prov.WireLength, prov.TagCount, prov.WireCrc32,
				       ((prov.Flags & XFERLIST_UPCI_FLAG_AUTHENTICATED) != 0U) ? "ED25519" : "UNSIGNED",
				       ((prov.Flags & XFERLIST_UPCI_FLAG_TIER1_HYBRID) != 0U) ? "TIER1_HYBRID" : "TIER2_CANONICAL",
				       rej);
				if (key_id != 0U)
					printf(" key_id=%u", key_id);
				if ((prov.Flags & XFERLIST_UPCI_FLAG_NV_ROLLBACK_ACTIVE) != 0U)
					printf(" nv_rb=ACTIVE(floor=%u)", rb_floor);
				printf("\n");
			} else if (tag_id == XFERLIST_TAG_NUMA_AFFINITY &&
				   payload_size >= sizeof(XFERLIST_NUMA_AFFINITY_DESC)) {
				XFERLIST_NUMA_AFFINITY_DESC numa;

				memcpy(&numa, payload, sizeof(numa));
				printf("[openSFI-UBoot] NUMA Affinity: domain=%u type=%u base=0x%016llx len=0x%016llx (%llu MiB)\n",
				       numa.ProximityDomain, numa.DomainType,
				       (unsigned long long)numa.BaseAddress,
				       (unsigned long long)numa.Length,
				       (unsigned long long)(numa.Length / (1024ULL * 1024ULL)));
			} else if (tag_id == XFERLIST_TAG_LOG &&
				   payload_size > sizeof(XFERLIST_LOG_HEADER)) {
				XFERLIST_LOG_HEADER lhdr;

				memcpy(&lhdr, payload, sizeof(lhdr));
				printf("[openSFI-UBoot] Log[%u]: %s\n",
				       lhdr.Instance, (const char *)payload + sizeof(lhdr));
			} else if (tag_id >= XFERLIST_TAG_VENDOR_MIN &&
				   tag_id <= XFERLIST_TAG_VENDOR_MAX &&
				   payload_size >= sizeof(UPCI_WIRE_VENDOR_EXT_HEADER)) {
				UPCI_WIRE_VENDOR_EXT_HEADER vext;

				memcpy(&vext, payload, sizeof(vext));
				printf("[openSFI-UBoot] Vendor Extension (0x%04x): vendor_id=0x%04x subtype=%u payload_bytes=%u\n",
				       tag_id, vext.PciVendorID, vext.SubType, vext.DataLength);
			} else if (tag_id == XFERLIST_TAG_ACPI_TABLE_AGGREGATE &&
				   payload_size >= sizeof(OPENSFI_ACPI_HEADER)) {
				OPENSFI_ACPI_HEADER acpi;
				char sig[5];
				char oem[7];
				bool ok;

				memcpy(&acpi, payload, sizeof(acpi));
				memcpy(sig, &acpi.Signature, 4U);
				sig[4] = '\0';
				memcpy(oem, acpi.OemId, 6U);
				oem[6] = '\0';
				ok = (acpi.Length <= payload_size) &&
				     (ub_sum8((const uint8_t *)payload, acpi.Length) == 0U);
				printf("[openSFI-UBoot] Ready ACPI Table (0x0004): sig='%s' len=%u oem='%s' checksum=%s\n",
				       sig, acpi.Length, oem, ok ? "VALID" : "INVALID");
			}
		}
	}

	st = ExecutePostSiliconInitOp(NULL, NULL, SFI_POST_INIT_OP_SMM_LOCK);
	printf("[openSFI-UBoot] ExecutePostSiliconInitOp(SMM_LOCK): status=0x%llx\n",
	       (unsigned long long)st);
	st = InitializeSilicon(&in_env, &out_env, SFI_STAGE_PREPARE_FOR_OS_HANDOFF);
	printf("[openSFI-UBoot] PREPARE_FOR_OS_HANDOFF: status=0x%llx\n",
	       (unsigned long long)st);
	st = ExecutePostSiliconInitOp(NULL, NULL, SFI_POST_INIT_OP_END_OF_POST);
	printf("[openSFI-UBoot] ExecutePostSiliconInitOp(END_OF_POST): status=0x%llx\n",
	       (unsigned long long)st);
	printf("=============================================================================\n\n");
}

int board_smbios_write_extra(ulong *current, int *handle)
{
	const XFERLIST_HEADER *tl;
	XFERLIST_ITERATOR iter;
	uint32_t tag_id;
	const void *payload;
	uint32_t payload_size;
	int total_len;
	uint16_t rec_idx;

	/* Ensure POST_PCI_INIT has run before SMBIOS/ACPI table construction */
	opensfi_uboot_run_stages();

	total_len = 0;
	rec_idx = 0U;
	tl = opensfi_uboot_get_tl();
	if (tl == NULL)
		return 0;

	/* 1. Ready SMBIOS Type 17 records (0x1004) */
	if (XferListIterInit(tl, &iter) == SFI_SUCCESS) {
		while (XferListIterNext(&iter, &tag_id, &payload, &payload_size)) {
			OPENSFI_SMBIOS_HEADER hdr;
			uint8_t *dst;

			if (tag_id != XFERLIST_TAG_SMBIOS_RECORD ||
			    payload_size < sizeof(OPENSFI_SMBIOS_HEADER) + 2U)
				continue;

			memcpy(&hdr, payload, sizeof(hdr));
			if (hdr.Length < sizeof(OPENSFI_SMBIOS_HEADER) ||
			    (uint32_t)hdr.Length + 2U > payload_size)
				continue;

			dst = (uint8_t *)(uintptr_t)(*current);
			memcpy(dst, payload, payload_size);
			hdr.Handle = (uint16_t)(0x1700U + rec_idx);
			memcpy(dst, &hdr, sizeof(hdr));

			*current += payload_size;
			(*handle)++;
			total_len += (int)payload_size;
			rec_idx++;

			printf("[openSFI-UBoot] Installed ready SMBIOS Type %u record (handle=0x%04x, %u B)\n",
			       hdr.Type, hdr.Handle, payload_size);
		}
	}

	/* 2. Synthesized SMBIOS Type 9 records from semantic 0x1007 PCIe topology */
	if (XferListIterInit(tl, &iter) == SFI_SUCCESS) {
		while (XferListIterNext(&iter, &tag_id, &payload, &payload_size)) {
			XFERLIST_PCIE_TOPOLOGY_HEADER pcie_hdr;
			const uint8_t *port_bytes;
			uint32_t pi;

			if (tag_id != XFERLIST_TAG_PCIE_TOPOLOGY ||
			    payload_size < sizeof(pcie_hdr))
				continue;

			memcpy(&pcie_hdr, payload, sizeof(pcie_hdr));
			port_bytes = (const uint8_t *)payload + sizeof(pcie_hdr);
			for (pi = 0U;
			     pi < pcie_hdr.PortCount &&
			     sizeof(pcie_hdr) + (pi + 1U) * sizeof(XFERLIST_PCIE_ROOT_PORT_DESC) <= payload_size;
			     pi++) {
				XFERLIST_PCIE_ROOT_PORT_DESC port;
				uint8_t t9_buf[128];
				uint32_t t9_len;
				uint16_t t9_handle;

				memcpy(&port, port_bytes + pi * sizeof(port), sizeof(port));
				t9_len = 0U;
				t9_handle = (uint16_t)(0x0900U + pi);
				if (OpenSfiBuildSmbiosType9FromPort(&port, t9_handle, t9_buf,
								    (uint32_t)sizeof(t9_buf),
								    &t9_len) != SFI_SUCCESS)
					continue;

				memcpy((void *)(uintptr_t)(*current), t9_buf, t9_len);
				*current += t9_len;
				(*handle)++;
				total_len += (int)t9_len;

				printf("[openSFI-UBoot] Synthesized SMBIOS Type 9 from 0x1007 (%s, slot=%u, %s)\n",
				       port.SlotDesignation,
				       port.PhysicalSlotNumber,
				       ((port.Flags & XFERLIST_PCIE_PORT_FLAG_ENABLED) != 0U)
					       ? "Available" : "Unavailable");
			}
		}
	}

	return total_len;
}

int opensfi_uboot_write_acpi(struct acpi_ctx *ctx)
{
	const XFERLIST_HEADER *tl;
	XFERLIST_ITERATOR iter;
	uint32_t tag_id;
	const void *payload;
	uint32_t payload_size;

	opensfi_uboot_run_stages();

	tl = opensfi_uboot_get_tl();
	if (tl == NULL)
		return 0;

	if (XferListIterInit(tl, &iter) != SFI_SUCCESS)
		return 0;

	while (XferListIterNext(&iter, &tag_id, &payload, &payload_size)) {
		OPENSFI_ACPI_HEADER acpi;
		char sig[5];
		void *dst;

		if (tag_id != XFERLIST_TAG_ACPI_TABLE_AGGREGATE ||
		    payload_size < sizeof(OPENSFI_ACPI_HEADER))
			continue;

		memcpy(&acpi, payload, sizeof(acpi));
		if (acpi.Length > payload_size ||
		    ub_sum8((const uint8_t *)payload, acpi.Length) != 0U)
			continue;

		/* U-Boot owns primary MCFG; install supplemental silicon tables (CEDT). */
		if (acpi.Signature == 0x4746434DU)
			continue;

		dst = ctx->current;
		memcpy(dst, payload, acpi.Length);
		acpi_add_table(ctx, dst);
		acpi_inc_align(ctx, acpi.Length);

		memcpy(sig, &acpi.Signature, 4U);
		sig[4] = '\0';
		printf("[openSFI-UBoot] Installed ready ACPI Table '%s' (%u B)\n",
		       sig, acpi.Length);
	}

	/* Synthesize dynamic ACPI AML SSDT ('SFIPCIE ') from 0x1007 + 0x1009 */
	{
		XFERLIST_UPCI_PROVENANCE_DESC prov;
		bool has_prov;
		OPENSFI_ACPI_SLOT_ENTRY slots[16];
		uint32_t slot_count;
		uint32_t ssdt_len;
		void *dst;

		memset(&prov, 0, sizeof(prov));
		has_prov = false;
		slot_count = 0U;
		if (XferListIterInit(tl, &iter) == SFI_SUCCESS) {
			while (XferListIterNext(&iter, &tag_id, &payload, &payload_size)) {
				if (tag_id == XFERLIST_TAG_UPCI_PROVENANCE &&
				    payload_size >= sizeof(prov)) {
					memcpy(&prov, payload, sizeof(prov));
					has_prov = true;
				} else if (tag_id == XFERLIST_TAG_PCIE_TOPOLOGY &&
					   payload_size >= sizeof(XFERLIST_PCIE_TOPOLOGY_HEADER)) {
					XFERLIST_PCIE_TOPOLOGY_HEADER pcie_hdr;
					const uint8_t *pbytes;
					uint32_t pi;

					memcpy(&pcie_hdr, payload, sizeof(pcie_hdr));
					pbytes = (const uint8_t *)payload + sizeof(pcie_hdr);
					for (pi = 0U;
					     pi < pcie_hdr.PortCount &&
					     slot_count < 16U &&
					     sizeof(pcie_hdr) + (pi + 1U) * sizeof(XFERLIST_PCIE_ROOT_PORT_DESC) <= payload_size;
					     pi++) {
						XFERLIST_PCIE_ROOT_PORT_DESC port;

						memcpy(&port, pbytes + pi * sizeof(port), sizeof(port));
						if (port.Segment == 0U && port.Bus == 0U) {
							memset(&slots[slot_count], 0, sizeof(slots[slot_count]));
							memcpy(&slots[slot_count].Port, &port, sizeof(port));
							slot_count++;
						}
					}
				}
			}
		}

		if (has_prov || slot_count > 0U) {
			dst = ctx->current;
			ssdt_len = 0U;
			if (OpenSfiBuildAcpiPcieSlotsSsdt(
				    "\\_SB.PCI0",
				    slots,
				    slot_count,
				    has_prov ? &prov : NULL,
				    OPENSFI_ACPI_SSDT_DEFINE_DEVICES,
				    (uint8_t *)dst,
				    8192U,
				    &ssdt_len) == SFI_SUCCESS &&
			    ssdt_len > sizeof(OPENSFI_ACPI_HEADER)) {
				acpi_add_table(ctx, dst);
				acpi_inc_align(ctx, ssdt_len);
				printf("[openSFI-UBoot] Synthesized & installed dynamic ACPI SSDT 'SFIPCIE ' (%u B, slots=%u)\n",
				       ssdt_len, slot_count);
			}
		}

		/* Synthesize dynamic ACPI AML SSDT ('SFIPERIP') from 0x100B + 0x100C + 0x2000+ */
		dst = ctx->current;
		ssdt_len = 0U;
		if (OpenSfiBuildAcpiBoardPeripheralsSsdt(
			    tl,
			    (uint8_t *)dst,
			    8192U,
			    &ssdt_len) == SFI_SUCCESS &&
		    ssdt_len > sizeof(OPENSFI_ACPI_HEADER)) {
			acpi_add_table(ctx, dst);
			acpi_inc_align(ctx, ssdt_len);
			printf("[openSFI-UBoot] Synthesized & installed dynamic ACPI SSDT 'SFIPERIP' (%u B)\n",
			       ssdt_len);
		}
	}

	return 0;
}
