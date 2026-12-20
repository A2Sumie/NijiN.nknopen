/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * Clean-room bare-metal AArch64 EL3 SC2007 Synopsys DWC PCIe Gen3 Root Complex
 * cold-init and polled NVMe 1.4 CFexpress Type B block driver.
 */

#ifndef NKNBOOT_NVME_CFE_H
#define NKNBOOT_NVME_CFE_H

#include "nknboot.h"

int      nvme_cfe_init(void);
bool     nvme_cfe_is_ready(void);
uint32_t nvme_cfe_active_port(void);
uint32_t nvme_cfe_sector_size(void);
uint64_t nvme_cfe_sector_count_512(void);

int      nvme_cfe_read_sectors(uint64_t lba512, uint8_t *out, uint32_t count);
int      nvme_cfe_write_sectors(uint64_t lba512, const uint8_t *in, uint32_t count);
int      nvme_cfe_flush(void);
void     nvme_cfe_shutdown(void);

#endif /* NKNBOOT_NVME_CFE_H */
