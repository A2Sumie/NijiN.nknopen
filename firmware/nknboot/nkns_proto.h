/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * NKNS v1 binary framed service protocol (SAPP_RECOVERY_SPEC.md §3).
 */

#ifndef NKNBOOT_NKNS_PROTO_H
#define NKNBOOT_NKNS_PROTO_H

#include "nknboot.h"

#define NKNS_VERSION   0x01u
#define NKNS_FLAG_RESP 0x01u
#define NKNS_FLAG_ERR  0x02u
#define NKNS_FLAG_MORE 0x04u

#define NKNS_HDR_LEN   16u
#define NKNS_CRC_LEN   4u
#define NKNS_MAX_REQ   4096u
#define NKNS_MAX_DATA  65536u
#define NKNS_NAND_PHYS_MULTI_MAX 30u /* 30 * 2112 = 63360 <= 65536 */
#define NKNS_NAND_LOG_MULTI_MAX  32u /* 32 * 2048 = 65536 */

/* NKNS v1 Opcodes */
enum nkns_opcode {
    NKNS_OP_HELLO                 = 0x0001u,
    NKNS_OP_STATUS                = 0x0002u,
    NKNS_OP_EXIT_SERVER           = 0x0003u,
    NKNS_OP_REBOOT                = 0x0004u,
    NKNS_OP_NOR_READ              = 0x0010u,
    NKNS_OP_NOR_HASH              = 0x0011u,
    NKNS_OP_NOR_ERASE_UNIT        = 0x0012u,
    NKNS_OP_NOR_PROGRAM_PAGE      = 0x0013u,
    NKNS_OP_NOR_VERIFY_BOOT       = 0x0014u,
    NKNS_OP_NOR_CRC32             = 0x0015u,
    NKNS_OP_NOR_ERASE_4K          = 0x0016u,
    NKNS_OP_NAND_INFO             = 0x0020u,
    NKNS_OP_NAND_READ_PHYS        = 0x0021u,
    NKNS_OP_NAND_READ_LOGICAL     = 0x0022u,
    NKNS_OP_NAND_READ_PHYS_MULTI  = 0x0023u,
    NKNS_OP_NAND_READ_LOG_MULTI   = 0x0024u,
    NKNS_OP_MEM_READ              = 0x0030u,
    NKNS_OP_MEM_WRITE             = 0x0031u,
    NKNS_OP_CARD_INFO             = 0x0040u,
    NKNS_OP_CARD_RUN_RECOVERY     = 0x0041u,
    NKNS_OP_CARD_BACKUP           = 0x0042u,
    NKNS_OP_DISP_CTRL             = 0x0050u,
    NKNS_OP_DISP_BUS              = 0x0051u,
};

/* Byte-stream transport abstraction (USB CDC-ACM / QEMU pipe / loopback) */
typedef struct {
    void *ctx;
    int (*read_exact)(void *ctx, uint8_t *dst, size_t len);
    int (*write_all)(void *ctx, const uint8_t *src, size_t len);
} nkns_transport_t;

int nkns_encode_frame(uint8_t *out, size_t out_cap,
                      uint8_t flags, uint16_t opcode, uint32_t seq,
                      const uint8_t *payload, uint32_t payload_len,
                      size_t *out_len);

int nkns_decode_frame(const uint8_t *raw, size_t raw_len,
                      uint8_t *flags_out, uint16_t *opcode_out, uint32_t *seq_out,
                      const uint8_t **payload_out, uint32_t *payload_len_out);

void nkns_serve_reset(void);
int  nkns_process_one_frame(nkns_transport_t *io);
int  nkns_serve_loop(nkns_transport_t *io);
bool nkns_exit_requested(void);
bool nkns_reboot_requested(void);
int  nkns_run_selftest(void);

#endif /* NKNBOOT_NKNS_PROTO_H */
