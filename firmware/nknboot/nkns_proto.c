/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 nknopen contributors
 *
 * NKNS v1 binary frame encoder/decoder, command dispatcher, and in-guest
 * loopback round-trip self-test (including EL3 fault-trapped MEM_READ).
 */

#include "nkns_proto.h"
#include "crypto.h"
#include "snor.h"
#include "nand.h"
#include "sdhci_fat32.h"
#include "recovery.h"
#include "backup_card.h"
#include "usb_dwc3.h"
#include "display.h"

static uint32_t g_last_err;
static uint32_t g_serve_stop;      /* 0=running, 1=exit_server, 2=reboot */
static uint32_t g_frames_served;
static uint8_t  g_req_buf[NKNS_HDR_LEN + NKNS_MAX_REQ + NKNS_CRC_LEN] __attribute__((aligned(16)));
static uint8_t  g_resp_buf[NKNS_HDR_LEN + NKNS_MAX_DATA + NKNS_CRC_LEN] __attribute__((aligned(16)));

int nkns_encode_frame(uint8_t *out, size_t out_cap,
                      uint8_t flags, uint16_t opcode, uint32_t seq,
                      const uint8_t *payload, uint32_t payload_len,
                      size_t *out_len) {
    if (!out || payload_len > NKNS_MAX_DATA) {
        return NKNS_ERR_BAD_ARG;
    }
    size_t total = (size_t)NKNS_HDR_LEN + (size_t)payload_len + (size_t)NKNS_CRC_LEN;
    if (total > out_cap) {
        return NKNS_ERR_BAD_ARG;
    }
    out[0] = 'N';
    out[1] = 'K';
    out[2] = 'N';
    out[3] = 'S';
    out[4] = NKNS_VERSION;
    out[5] = flags;
    wr_le16(out + 6, opcode);
    wr_le32(out + 8, seq);
    wr_le32(out + 12, payload_len);
    if (payload_len > 0u && payload) {
        kmemcpy(out + NKNS_HDR_LEN, payload, payload_len);
    }
    uint32_t crc = crc32_calc(out, (size_t)NKNS_HDR_LEN + (size_t)payload_len);
    wr_le32(out + NKNS_HDR_LEN + payload_len, crc);
    if (out_len) {
        *out_len = total;
    }
    return NKNS_OK;
}

int nkns_decode_frame(const uint8_t *raw, size_t raw_len,
                      uint8_t *flags_out, uint16_t *opcode_out, uint32_t *seq_out,
                      const uint8_t **payload_out, uint32_t *payload_len_out) {
    if (!raw || raw_len < NKNS_HDR_LEN + NKNS_CRC_LEN) {
        return NKNS_ERR_BAD_ARG;
    }
    if (raw[0] != 'N' || raw[1] != 'K' || raw[2] != 'N' || raw[3] != 'S') {
        return NKNS_ERR_BAD_ARG;
    }
    if (raw[4] != NKNS_VERSION) {
        return NKNS_ERR_UNSUPPORTED;
    }
    uint32_t plen = rd_le32(raw + 12);
    if (plen > NKNS_MAX_DATA || raw_len != (size_t)NKNS_HDR_LEN + (size_t)plen + (size_t)NKNS_CRC_LEN) {
        return NKNS_ERR_BAD_ARG;
    }
    uint32_t got_crc = rd_le32(raw + NKNS_HDR_LEN + plen);
    uint32_t exp_crc = crc32_calc(raw, (size_t)NKNS_HDR_LEN + (size_t)plen);
    if (got_crc != exp_crc) {
        return NKNS_ERR_CRC;
    }
    if (flags_out)       *flags_out = raw[5];
    if (opcode_out)      *opcode_out = rd_le16(raw + 6);
    if (seq_out)         *seq_out = rd_le32(raw + 8);
    if (payload_out)     *payload_out = raw + NKNS_HDR_LEN;
    if (payload_len_out) *payload_len_out = plen;
    return NKNS_OK;
}

static int send_ok_inplace(nkns_transport_t *io, uint16_t op, uint32_t seq, uint32_t plen) {
    if (plen > NKNS_MAX_DATA) {
        return NKNS_ERR_BAD_ARG;
    }
    g_resp_buf[0] = 'N';
    g_resp_buf[1] = 'K';
    g_resp_buf[2] = 'N';
    g_resp_buf[3] = 'S';
    g_resp_buf[4] = NKNS_VERSION;
    g_resp_buf[5] = NKNS_FLAG_RESP;
    wr_le16(g_resp_buf + 6, op);
    wr_le32(g_resp_buf + 8, seq);
    wr_le32(g_resp_buf + 12, plen);
    uint32_t crc = crc32_calc(g_resp_buf, (size_t)NKNS_HDR_LEN + (size_t)plen);
    wr_le32(g_resp_buf + NKNS_HDR_LEN + plen, crc);
    return io->write_all(io->ctx, g_resp_buf, (size_t)NKNS_HDR_LEN + (size_t)plen + (size_t)NKNS_CRC_LEN);
}

static int send_err(nkns_transport_t *io, uint16_t op, uint32_t seq,
                    uint32_t code, const char *detail) {
    g_last_err = code;
    uint8_t body[128];
    wr_le32(body, code);
    size_t dlen = detail ? kstrlen(detail) : 0u;
    if (dlen > sizeof(body) - 4u) dlen = sizeof(body) - 4u;
    if (dlen > 0u) kmemcpy(body + 4, detail, dlen);
    size_t flen = 0;
    int rc = nkns_encode_frame(g_resp_buf, sizeof(g_resp_buf),
                               NKNS_FLAG_RESP | NKNS_FLAG_ERR, op, seq,
                               body, (uint32_t)(4u + dlen), &flen);
    if (rc != NKNS_OK) return rc;
    return io->write_all(io->ctx, g_resp_buf, flen);
}

static int send_fault_err(nkns_transport_t *io, uint16_t op, uint32_t seq,
                          const fault_info_t *fi) {
    g_last_err = NKNS_ERR_FAULT;
    uint8_t body[28];
    wr_le32(body + 0,  NKNS_ERR_FAULT);
    wr_le64(body + 4,  fi->esr);
    wr_le64(body + 12, fi->far);
    wr_le64(body + 20, fi->elr);
    size_t flen = 0;
    int rc = nkns_encode_frame(g_resp_buf, sizeof(g_resp_buf),
                               NKNS_FLAG_RESP | NKNS_FLAG_ERR, op, seq,
                               body, sizeof(body), &flen);
    if (rc != NKNS_OK) return rc;
    return io->write_all(io->ctx, g_resp_buf, flen);
}

static uint8_t detect_runtime_model_disc(void) {
    uint32_t magic = 0u, hdr24 = 0u;
    fault_info_t fi;
    if (probe_read32(SC2007_SAPP_LOAD_ADDR + 0x1510ULL, &magic, &fi) == 0 &&
        magic == 0x50504153u && /* "SAPP" little-endian */
        probe_read32(SC2007_SAPP_LOAD_ADDR + 0x1524ULL, &hdr24, &fi) == 0) {
        uint8_t disc = (uint8_t)((hdr24 >> 8) & 0xFFu);
        if (disc != 0u) {
            return disc;
        }
    }
    return (uint8_t)NKN_MODEL_DISC;
}

static int dispatch_request(nkns_transport_t *io, uint16_t op, uint32_t seq,
                            const uint8_t *req, uint32_t rlen) {
    uint8_t *p = g_resp_buf + NKNS_HDR_LEN;

    switch (op) {
    case NKNS_OP_HELLO: {
        if (rlen != 0u) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "hello expects empty payload");
        kmemset(p, 0, 64);
        p[0] = detect_runtime_model_disc();
        p[1] = (uint8_t)NKN_QUAL_LEVEL;
        uint16_t caps_lo = 0x1E7Fu; /* base 0x007F + bit9 CARD_BACKUP + bit10 fast bulk + bit11 NOR_ERASE_4K + bit12 DISP/MEM_WRITE */
        if (usb_dwc3_present()) {
            caps_lo |= 0x0080u; /* bit7: DWC3 USB CDC-ACM hardware active */
        }
#if NKN_READONLY_NOR
        caps_lo |= 0x0100u;     /* bit8: generic read-only NOR safety lock */
#endif
        wr_le16(p + 2,  caps_lo);
        wr_le32(p + 4,  0u);
        wr_le32(p + 8,  SC2007_SNOR_WIN_SIZE);
        wr_le32(p + 12, snor_unit_size());
        wr_le32(p + 16, SC2007_SNOR_BOOT_END);
        wr_le32(p + 20, SC2007_SNOR_EG_END);
        wr_le32(p + 24, nand_total_blocks());
        wr_le32(p + 28, NAND_PPB);
        size_t tlen = kstrlen(NKN_BUILD_TAG);
        if (tlen > 31u) tlen = 31u;
        kmemcpy(p + 32, NKN_BUILD_TAG, tlen);
        return send_ok_inplace(io, op, seq, 64u);
    }

    case NKNS_OP_STATUS: {
        if (rlen != 0u) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "status expects empty payload");
        uint32_t boot_crc = 0;
        int crc_rc = snor_crc32(0u, SC2007_SNOR_BOOT_END, &boot_crc);
        if (crc_rc != NKNS_OK) {
            g_last_err = (uint32_t)crc_rc;
            boot_crc = 0u;
        }
        wr_le32(p + 0,  g_last_err);
        wr_le32(p + 4,  boot_crc);
        wr_le32(p + 8,  snor_stat_erases());
        wr_le32(p + 12, snor_stat_programs());
        wr_le32(p + 16, card_is_ready() ? 1u : 0u);
        wr_le32(p + 20, nand_is_ready() ? 1u : 0u);
        return send_ok_inplace(io, op, seq, 24u);
    }

    case NKNS_OP_EXIT_SERVER: {
        if (rlen != 0u) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "exit_server expects empty");
        g_serve_stop = 1u;
        wr_le32(p + 0, 0u);
        return send_ok_inplace(io, op, seq, 4u);
    }

    case NKNS_OP_REBOOT: {
        if (rlen != 0u) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "reboot expects empty");
        g_serve_stop = 2u;
        wr_le32(p + 0, 1u);
        return send_ok_inplace(io, op, seq, 4u);
    }

    case NKNS_OP_NOR_READ: {
        if (rlen != 8u) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "nor_read needs 8B");
        uint32_t off = rd_le32(req + 0);
        uint32_t len = rd_le32(req + 4);
        if (len > NKNS_MAX_DATA) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "nor_read len>65536");
        int rc = snor_read(off, p, len);
        if (rc != NKNS_OK) return send_err(io, op, seq, (uint32_t)rc, "nor_read failed");
        return send_ok_inplace(io, op, seq, len);
    }

    case NKNS_OP_NOR_HASH: {
        if (rlen != 8u) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "nor_hash needs 8B");
        uint32_t off = rd_le32(req + 0);
        uint32_t len = rd_le32(req + 4);
        uint32_t crc = 0;
        uint8_t  sha[32];
        int rc = snor_hash(off, len, &crc, sha);
        if (rc != NKNS_OK) return send_err(io, op, seq, (uint32_t)rc, "nor_hash failed");
        wr_le32(p + 0, crc);
        kmemcpy(p + 4, sha, 32);
        return send_ok_inplace(io, op, seq, 36u);
    }

    case NKNS_OP_NOR_CRC32: {
        if (rlen != 8u) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "nor_crc32 needs 8B");
        uint32_t off = rd_le32(req + 0);
        uint32_t len = rd_le32(req + 4);
        uint32_t crc = 0;
        int rc = snor_crc32(off, len, &crc);
        if (rc != NKNS_OK) return send_err(io, op, seq, (uint32_t)rc, "nor_crc32 failed");
        wr_le32(p + 0, crc);
        return send_ok_inplace(io, op, seq, 4u);
    }

    case NKNS_OP_NOR_ERASE_UNIT: {
        if (rlen != 12u) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "nor_erase needs 12B");
        uint32_t unit  = rd_le32(req + 0);
        uint32_t crc   = rd_le32(req + 4);
        uint32_t flags = rd_le32(req + 8);
        int rc = snor_erase_unit_64k(unit, crc, (flags & SNOR_FLAG_ALLOW_TAIL_DANGER) | SNOR_FLAG_CHECK_CRC);
        if (rc != NKNS_OK) return send_err(io, op, seq, (uint32_t)rc, "nor_erase rejected");
        wr_le32(p + 0, unit);
        wr_le32(p + 4, 1u);
        return send_ok_inplace(io, op, seq, 8u);
    }

    case NKNS_OP_NOR_ERASE_4K: {
        if (rlen != 12u) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "nor_erase_4k needs 12B");
        uint32_t off   = rd_le32(req + 0);
        uint32_t crc   = rd_le32(req + 4);
        uint32_t flags = rd_le32(req + 8);
        int rc = snor_erase_subsector_4k(off, crc, (flags & SNOR_FLAG_ALLOW_TAIL_DANGER) | SNOR_FLAG_CHECK_CRC);
        if (rc != NKNS_OK) return send_err(io, op, seq, (uint32_t)rc, "nor_erase_4k rejected");
        wr_le32(p + 0, off);
        wr_le32(p + 4, 1u);
        return send_ok_inplace(io, op, seq, 8u);
    }

    case NKNS_OP_NOR_PROGRAM_PAGE: {
        if (rlen < 12u || rlen > 8u + 256u) {
            return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "nor_program invalid len");
        }
        uint32_t off   = rd_le32(req + 0);
        uint32_t flags = rd_le32(req + 4);
        uint32_t dlen  = rlen - 8u;
        int rc = snor_program_page(off, req + 8, dlen, flags & SNOR_FLAG_ALLOW_TAIL_DANGER);
        if (rc != NKNS_OK) return send_err(io, op, seq, (uint32_t)rc, "nor_program failed");
        uint32_t rb_crc = 0;
        snor_crc32(off, dlen, &rb_crc);
        wr_le32(p + 0, off);
        wr_le32(p + 4, dlen);
        wr_le32(p + 8, rb_crc);
        return send_ok_inplace(io, op, seq, 12u);
    }

    case NKNS_OP_NOR_VERIFY_BOOT: {
        if (rlen != 0u) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "nor_verify_boot expects empty");
        uint32_t boot_crc = 0, tail_crc = 0;
        uint8_t  boot_sha[32];
        int rc = snor_hash(0u, SC2007_SNOR_BOOT_END, &boot_crc, boot_sha);
        if (rc != NKNS_OK) return send_err(io, op, seq, (uint32_t)rc, "boot hash failed");
        rc = snor_crc32(SC2007_SNOR_EG_END, SC2007_SNOR_TAIL_SIZE, &tail_crc);
        if (rc != NKNS_OK) return send_err(io, op, seq, (uint32_t)rc, "tail crc failed");
        wr_le32(p + 0, boot_crc);
        kmemcpy(p + 4, boot_sha, 32);
        wr_le32(p + 36, tail_crc);
        return send_ok_inplace(io, op, seq, 40u);
    }

    case NKNS_OP_NAND_INFO: {
        if (rlen != 0u) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "nand_info expects empty");
        if (!nand_hw_is_ready()) {
            (void)nand_init_and_mount();
        }
        nand_info_t ni;
        nand_get_info(&ni);
        wr_le32(p + 0,  ni.mounted);
        wr_le32(p + 4,  ni.total_blocks);
        wr_le32(p + 8,  ni.logical_pages);
        wr_le32(p + 12, ni.mapped_pages);
        wr_le64(p + 16, ni.sb_seq);
        kmemcpy(p + 24, ni.nisi_magic, 4);
        return send_ok_inplace(io, op, seq, 28u);
    }

    case NKNS_OP_NAND_READ_PHYS: {
        if (rlen != 4u) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "nand_read_phys needs 4B");
        if (!nand_hw_is_ready()) {
            (void)nand_init_and_mount();
        }
        uint32_t ppage = rd_le32(req + 0);
        int rc = nand_read_phys(ppage, p, p + NAND_MAIN_SIZE);
        if (rc != NKNS_OK) return send_err(io, op, seq, (uint32_t)rc, "nand_read_phys failed");
        return send_ok_inplace(io, op, seq, NAND_PAGE_SIZE);
    }

    case NKNS_OP_NAND_READ_LOGICAL: {
        if (rlen != 4u) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "nand_read_logical needs 4B");
        if (!nand_hw_is_ready()) {
            (void)nand_init_and_mount();
        }
        uint32_t lpn = rd_le32(req + 0);
        int rc = nand_read_logical(lpn, p);
        if (rc != NKNS_OK) return send_err(io, op, seq, (uint32_t)rc, "nand_read_logical failed");
        return send_ok_inplace(io, op, seq, NAND_MAIN_SIZE);
    }

    case NKNS_OP_NAND_READ_PHYS_MULTI: {
        if (rlen != 8u) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "nand_read_phys_multi needs 8B");
        if (!nand_hw_is_ready()) {
            (void)nand_init_and_mount();
        }
        uint32_t start = rd_le32(req + 0);
        uint32_t count = rd_le32(req + 4);
        if (count == 0u || count > NKNS_NAND_PHYS_MULTI_MAX) {
            return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "nand_read_phys_multi count invalid");
        }
        for (uint32_t i = 0; i < count; i++) {
            uint8_t *dst = p + (size_t)i * (size_t)NAND_PAGE_SIZE;
            int rc = nand_read_phys(start + i, dst, dst + NAND_MAIN_SIZE);
            if (rc != NKNS_OK) return send_err(io, op, seq, (uint32_t)rc, "nand_read_phys_multi failed");
        }
        return send_ok_inplace(io, op, seq, count * NAND_PAGE_SIZE);
    }

    case NKNS_OP_NAND_READ_LOG_MULTI: {
        if (rlen != 8u) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "nand_read_log_multi needs 8B");
        if (!nand_hw_is_ready()) {
            (void)nand_init_and_mount();
        }
        uint32_t start = rd_le32(req + 0);
        uint32_t count = rd_le32(req + 4);
        if (count == 0u || count > NKNS_NAND_LOG_MULTI_MAX) {
            return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "nand_read_log_multi count invalid");
        }
        for (uint32_t i = 0; i < count; i++) {
            int rc = nand_read_logical(start + i, p + (size_t)i * (size_t)NAND_MAIN_SIZE);
            if (rc != NKNS_OK) return send_err(io, op, seq, (uint32_t)rc, "nand_read_log_multi failed");
        }
        return send_ok_inplace(io, op, seq, count * NAND_MAIN_SIZE);
    }

    case NKNS_OP_MEM_READ: {
        if (rlen != 12u) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "mem_read needs 12B");
        uint64_t addr = rd_le64(req + 0);
        uint32_t len  = rd_le32(req + 8);
        if ((addr & 3ULL) != 0ULL || len < 4u || len > 1024u || (len & 3u) != 0u) {
            return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "mem_read alignment/range");
        }
        for (uint32_t off = 0; off < len; off += 4u) {
            uint32_t val = 0;
            fault_info_t fi;
            if (probe_read32(addr + (uint64_t)off, &val, &fi) != 0) {
                return send_fault_err(io, op, seq, &fi);
            }
            wr_le32(p + off, val);
        }
        return send_ok_inplace(io, op, seq, len);
    }

    case NKNS_OP_MEM_WRITE: {
        if (rlen < 16u || ((rlen - 12u) & 3u) != 0u) {
            return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "mem_write payload len");
        }
        uint64_t addr  = rd_le64(req + 0);
        uint32_t count = rd_le32(req + 8);
        if ((addr & 3ULL) != 0ULL || count == 0u || count > 64u || rlen != 12u + count * 4u) {
            return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "mem_write alignment/count");
        }
        uint32_t last_rb = 0u;
        for (uint32_t i = 0u; i < count; i++) {
            uint64_t a = addr + (uint64_t)i * 4ULL;
            uint32_t v = rd_le32(req + 12u + i * 4u);
            fault_info_t fi;
            if (probe_write32(a, v, &fi) != 0) {
                return send_fault_err(io, op, seq, &fi);
            }
            if (i + 1u == count) {
                (void)probe_read32(a, &last_rb, &fi);
            }
        }
        wr_le32(p + 0, count);
        wr_le32(p + 4, last_rb);
        return send_ok_inplace(io, op, seq, 8u);
    }

    case NKNS_OP_CARD_INFO: {
        if (rlen != 0u) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "card_info expects empty");
        if (!card_is_ready()) {
            (void)card_init_and_mount();
        }
        card_info_t ci;
        card_get_info(&ci);
        wr_le32(p + 0, ci.ready);
        wr_le32(p + 4, ci.part_lba);
        wr_le32(p + 8, ci.part_sectors);
        p[12] = ci.fs_type;
        return send_ok_inplace(io, op, seq, 13u);
    }

    case NKNS_OP_CARD_RUN_RECOVERY: {
        if (rlen != 0u) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "card_run_recovery expects empty");
        recovery_result_t rr;
        recovery_run_from_card(&rr);
        wr_le32(p + 0,  rr.status);
        wr_le32(p + 4,  rr.units_written);
        wr_le32(p + 8,  rr.boot_crc_before);
        wr_le32(p + 12, rr.boot_crc_after);
        kmemcpy(p + 16, rr.eg_sha256, 32);
        return send_ok_inplace(io, op, seq, 48u);
    }

    case NKNS_OP_CARD_BACKUP: {
        if (rlen != 12u) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "card_backup needs 12B");
        uint32_t scope_mask     = rd_le32(req + 0);
        uint32_t max_nor_bytes  = rd_le32(req + 4);
        uint32_t max_nand_pages = rd_le32(req + 8);
        card_backup_result_t br;
        (void)card_backup_execute(scope_mask, max_nor_bytes, max_nand_pages, &br);
        wr_le32(p + 0,  br.status);
        wr_le32(p + 4,  br.scope_done);
        wr_le32(p + 8,  br.nor_bytes);
        wr_le32(p + 12, br.nor_crc32);
        wr_le32(p + 16, br.nand_phys_pages);
        wr_le32(p + 20, br.nand_phys_crc32);
        wr_le32(p + 24, br.nand_log_pages);
        wr_le32(p + 28, br.nand_log_crc32);
        wr_le32(p + 32, br.boot_crc32);
        wr_le32(p + 36, br.tail_crc32);
        return send_ok_inplace(io, op, seq, 40u);
    }

    case NKNS_OP_DISP_CTRL: {
        if (rlen != 4u) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "disp_ctrl needs 4B");
        uint8_t action = req[0];
        uint8_t a0     = req[1];
        uint8_t a1     = req[2];
        uint8_t a2     = req[3];
        int op_rc = NKNS_OK;

        switch (action) {
        case 0u: /* STATUS */
            break;
        case 1u: /* INIT (a0=force_reinit, a1=pattern_id) */
            if (a0 != 0u && display_is_ready()) {
                display_shutdown();
            }
            if (!display_is_ready()) {
                op_rc = display_init();
            }
            if (op_rc == NKNS_OK && display_is_ready()) {
                display_draw_test_pattern((uint32_t)a1, 0u);
                display_present();
            }
            break;
        case 2u: /* PATTERN (a0=pattern_id) */
            if (!display_is_ready()) {
                op_rc = NKNS_ERR_NOT_READY;
            } else {
                display_draw_test_pattern((uint32_t)a0, 0u);
                display_present();
            }
            break;
        case 3u: /* BACKLIGHT (a0=duty, a1=also_dcs51) */
            if (!display_is_ready()) {
                op_rc = NKNS_ERR_NOT_READY;
            } else {
                display_set_backlight_duty(a0, a1 != 0u);
            }
            break;
        case 4u: /* OFF / SHUTDOWN */
            display_shutdown();
            break;
        case 5u: /* PRESENT / FLUSH */
            if (!display_is_ready()) {
                op_rc = NKNS_ERR_NOT_READY;
            } else {
                display_present();
            }
            break;
        case 6u: /* PANEL_REINIT */
            op_rc = display_reinit_panel();
            if (op_rc == NKNS_OK) {
                display_present();
            }
            break;
        case 8u: /* SOLID_RGB (a0=R, a1=G, a2=B) */
            if (!display_is_ready()) {
                op_rc = NKNS_ERR_NOT_READY;
            } else {
                display_draw_test_pattern(8u, DISPLAY_RGB(a0, a1, a2));
                display_present();
            }
            break;
        default:
            return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "disp_ctrl unknown action");
        }

        display_diag_t dg;
        display_get_diag(&dg);
        wr_le32(p + 0,  (action == 0u) ? (uint32_t)dg.last_rc : (uint32_t)op_rc);
        wr_le32(p + 4,  dg.flags);
        wr_le32(p + 8,  dg.width);
        wr_le32(p + 12, dg.height);
        wr_le32(p + 16, dg.frames_presented);
        wr_le32(p + 20, dg.stage_reached);
        wr_le64(p + 24, dg.color_phys);
        wr_le32(p + 32, dg.pmu_pwr_stat);
        wr_le32(p + 36, dg.i2c0_diag);
        wr_le32(p + 40, dg.disp_ch0_ctrl);
        wr_le32(p + 44, dg.disp_l0_size);
        wr_le32(p + 48, dg.ddrc_alt);
        wr_le32(p + 52, dg.fault_trapped);
        return send_ok_inplace(io, op, seq, 56u);
    }

    case NKNS_OP_DISP_BUS: {
        if (rlen < 4u) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "disp_bus needs >=4B");
        uint8_t bus = req[0];
        if (bus == 0u) { /* SPI9_SEND */
            if (rlen < 6u || ((rlen - 4u) & 1u) != 0u) {
                return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "disp_bus spi9 len");
            }
            size_t count = (size_t)(rlen - 4u) / 2u;
            if (count == 0u || count > 128u) {
                return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "disp_bus spi9 count");
            }
            uint16_t words[128];
            for (size_t i = 0u; i < count; i++) {
                words[i] = rd_le16(req + 4u + i * 2u);
            }
            uint16_t delay_ms_after = rd_le16(req + 2u);
            int rc = display_bus_spi9_send(words, count, req[1] != 0u, delay_ms_after);
            wr_le32(p + 0, (uint32_t)rc);
            wr_le32(p + 4, (rc == NKNS_OK) ? (uint32_t)count : 0u);
            display_diag_t dg;
            display_get_diag(&dg);
            wr_le32(p + 8, dg.flags);
            return send_ok_inplace(io, op, seq, 12u);
        } else if (bus == 1u) { /* I2C0_WRITE */
            if (rlen != 4u) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "disp_bus i2c_write needs 4B");
            uint32_t isr = 0u, sr = 0u;
            int rc = display_bus_i2c0_write(req[1], req[2], req[3], &isr, &sr);
            wr_le32(p + 0, (uint32_t)rc);
            wr_le32(p + 4, isr);
            wr_le32(p + 8, sr);
            return send_ok_inplace(io, op, seq, 12u);
        } else if (bus == 2u) { /* I2C0_READ */
            if (rlen != 4u) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "disp_bus i2c_read needs 4B");
            uint8_t n = req[3];
            if (n == 0u || n > 16u) return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "disp_bus i2c_read len 1..16");
            uint32_t isr = 0u, sr = 0u;
            kmemset(p + 12u, 0, n);
            int rc = display_bus_i2c0_read(req[1], req[2], p + 12u, (size_t)n, &isr, &sr);
            wr_le32(p + 0, (uint32_t)rc);
            wr_le32(p + 4, isr);
            wr_le32(p + 8, sr);
            return send_ok_inplace(io, op, seq, 12u + (uint32_t)n);
        }
        return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "disp_bus unknown mode");
    }

    default:
        return send_err(io, op, seq, NKNS_ERR_UNSUPPORTED, "unknown opcode");
    }
}

static int sync_frame_magic(nkns_transport_t *io) {
    static const uint8_t magic[4] = { 'N', 'K', 'N', 'S' };
    size_t matched = 0u;
    while (matched < 4u) {
        uint8_t b = 0u;
        int rc = io->read_exact(io->ctx, &b, 1u);
        if (rc != NKNS_OK) {
            return rc;
        }
        if (b == magic[matched]) {
            g_req_buf[matched++] = b;
        } else if (b == magic[0]) {
            g_req_buf[0] = b;
            matched = 1u;
        } else {
            matched = 0u;
        }
    }
    return NKNS_OK;
}

int nkns_process_one_frame(nkns_transport_t *io) {
    if (!io || !io->read_exact || !io->write_all) {
        return NKNS_ERR_BAD_ARG;
    }

    int rc = sync_frame_magic(io);
    if (rc != NKNS_OK) {
        return rc;
    }
    rc = io->read_exact(io->ctx, g_req_buf + 4, NKNS_HDR_LEN - 4u);
    if (rc != NKNS_OK) {
        return rc;
    }
    uint32_t plen = rd_le32(g_req_buf + 12);
    if (plen > NKNS_MAX_REQ) {
        return send_err(io, rd_le16(g_req_buf + 6), rd_le32(g_req_buf + 8),
                        NKNS_ERR_BAD_ARG, "payload too large");
    }
    rc = io->read_exact(io->ctx, g_req_buf + NKNS_HDR_LEN, (size_t)plen + NKNS_CRC_LEN);
    if (rc != NKNS_OK) {
        return rc;
    }

    uint8_t flags = 0;
    uint16_t op = 0;
    uint32_t seq = 0;
    const uint8_t *payload = NULL;
    uint32_t dlen = 0;
    rc = nkns_decode_frame(g_req_buf, (size_t)NKNS_HDR_LEN + (size_t)plen + NKNS_CRC_LEN,
                           &flags, &op, &seq, &payload, &dlen);
    if (rc != NKNS_OK) {
        return send_err(io, rd_le16(g_req_buf + 6), rd_le32(g_req_buf + 8),
                        (uint32_t)rc, "frame decode/crc error");
    }
    if (flags & NKNS_FLAG_RESP) {
        return send_err(io, op, seq, NKNS_ERR_BAD_ARG, "unexpected resp flag");
    }
    g_frames_served++;
    return dispatch_request(io, op, seq, payload, dlen);
}

void nkns_serve_reset(void) {
    g_serve_stop = 0u;
    g_frames_served = 0u;
}

int nkns_serve_loop(nkns_transport_t *io) {
    if (!io || !io->read_exact || !io->write_all) {
        return NKNS_ERR_BAD_ARG;
    }
    nkns_serve_reset();
    while (g_serve_stop == 0u) {
        int rc = nkns_process_one_frame(io);
        if (rc == NKNS_ERR_IO || rc == NKNS_ERR_NOT_READY) {
            return rc;
        }
    }
    return NKNS_OK;
}

bool nkns_exit_requested(void) {
    return g_serve_stop != 0u;
}

bool nkns_reboot_requested(void) {
    return g_serve_stop == 2u;
}

/* --- In-guest loopback round-trip self-test --- */

typedef struct {
    uint8_t  rx_buf[NKNS_HDR_LEN + NKNS_MAX_REQ + NKNS_CRC_LEN];
    size_t   rx_len;
    size_t   rx_pos;
    uint8_t  tx_buf[NKNS_HDR_LEN + NKNS_MAX_DATA + NKNS_CRC_LEN];
    size_t   tx_len;
} loopback_ctx_t;

static loopback_ctx_t g_lb;

static int lb_read_exact(void *ctx, uint8_t *dst, size_t len) {
    loopback_ctx_t *lb = (loopback_ctx_t *)ctx;
    if (lb->rx_pos + len > lb->rx_len) {
        return NKNS_ERR_IO;
    }
    kmemcpy(dst, lb->rx_buf + lb->rx_pos, len);
    lb->rx_pos += len;
    return NKNS_OK;
}

static int lb_write_all(void *ctx, const uint8_t *src, size_t len) {
    loopback_ctx_t *lb = (loopback_ctx_t *)ctx;
    if (lb->tx_len + len > sizeof(lb->tx_buf)) {
        return NKNS_ERR_IO;
    }
    kmemcpy(lb->tx_buf + lb->tx_len, src, len);
    lb->tx_len += len;
    return NKNS_OK;
}

static int lb_call(uint16_t op, uint32_t seq,
                   const uint8_t *req, uint32_t rlen,
                   uint8_t *flags_out, const uint8_t **resp_out, uint32_t *resp_len_out) {
    g_lb.rx_pos = 0;
    g_lb.rx_len = 0;
    g_lb.tx_len = 0;

    int rc = nkns_encode_frame(g_lb.rx_buf, sizeof(g_lb.rx_buf),
                               0u, op, seq, req, rlen, &g_lb.rx_len);
    if (rc != NKNS_OK) return rc;

    nkns_transport_t io = { &g_lb, lb_read_exact, lb_write_all };
    rc = nkns_process_one_frame(&io);
    if (rc != NKNS_OK) return rc;

    uint16_t rop = 0;
    uint32_t rseq = 0;
    rc = nkns_decode_frame(g_lb.tx_buf, g_lb.tx_len,
                           flags_out, &rop, &rseq, resp_out, resp_len_out);
    if (rc != NKNS_OK) return rc;
    if (rop != op || rseq != seq || ((*flags_out) & NKNS_FLAG_RESP) == 0u) {
        return NKNS_ERR_VERIFY;
    }
    return NKNS_OK;
}

int nkns_run_selftest(void) {
    uint8_t  flags = 0;
    const uint8_t *rp = NULL;
    uint32_t rlen = 0;
    uint32_t seq = 1;
    uint8_t  req[16];

    /* 1. HELLO */
    if (lb_call(NKNS_OP_HELLO, seq++, NULL, 0, &flags, &rp, &rlen) != NKNS_OK ||
        (flags & NKNS_FLAG_ERR) || rlen != 64u || rp[0] != detect_runtime_model_disc() ||
        rd_le32(rp + 8) != SC2007_SNOR_WIN_SIZE) {
        uart_puts("NKNS_SELFTEST:FAIL step=HELLO\n");
        return NKNS_ERR_VERIFY;
    }
    uart_puts("NKNS_SELFTEST:HELLO ok disc=0x");
    uart_puthex8(rp[0]);
    uart_puts(" qual=");
    uart_putdec(rp[1]);
    uart_puts(" tag=");
    uart_puts((const char *)(rp + 32));
    uart_puts("\n");

    /* 2. STATUS */
    if (lb_call(NKNS_OP_STATUS, seq++, NULL, 0, &flags, &rp, &rlen) != NKNS_OK ||
        (flags & NKNS_FLAG_ERR) || rlen != 24u) {
        uart_puts("NKNS_SELFTEST:FAIL step=STATUS\n");
        return NKNS_ERR_VERIFY;
    }

    /* 3. NOR_VERIFY_BOOT */
    if (lb_call(NKNS_OP_NOR_VERIFY_BOOT, seq++, NULL, 0, &flags, &rp, &rlen) != NKNS_OK ||
        (flags & NKNS_FLAG_ERR) || rlen != 40u) {
        uart_puts("NKNS_SELFTEST:FAIL step=NOR_VERIFY_BOOT\n");
        return NKNS_ERR_VERIFY;
    }
    uart_puts("NKNS_SELFTEST:NOR_VERIFY_BOOT ok boot_crc=0x");
    uart_puthex32(rd_le32(rp + 0));
    uart_puts(" tail_crc=0x");
    uart_puthex32(rd_le32(rp + 36));
    uart_puts("\n");

    /* 4. NOR_READ(0x0, 16) + NOR_HASH(0x160000, 64KiB) */
    wr_le32(req + 0, 0u);
    wr_le32(req + 4, 16u);
    if (lb_call(NKNS_OP_NOR_READ, seq++, req, 8, &flags, &rp, &rlen) != NKNS_OK ||
        (flags & NKNS_FLAG_ERR) || rlen != 16u) {
        uart_puts("NKNS_SELFTEST:FAIL step=NOR_READ\n");
        return NKNS_ERR_VERIFY;
    }
    uint8_t boot0_copy[16];
    kmemcpy(boot0_copy, rp, 16);

    uint32_t live_unit_sz = snor_unit_size();
    uint32_t boot_units = SC2007_SNOR_BOOT_END / live_unit_sz;
    uint32_t tail_unit = SC2007_SNOR_EG_END / live_unit_sz;

    wr_le32(req + 0, SC2007_SNOR_EG_START);
    wr_le32(req + 4, live_unit_sz);
    if (lb_call(NKNS_OP_NOR_HASH, seq++, req, 8, &flags, &rp, &rlen) != NKNS_OK ||
        (flags & NKNS_FLAG_ERR) || rlen != 36u) {
        uart_puts("NKNS_SELFTEST:FAIL step=NOR_HASH\n");
        return NKNS_ERR_VERIFY;
    }
    uint32_t eg_unit22_crc = rd_le32(rp + 0);

    /* 4b. NOR_CRC32 matches NOR_HASH CRC32 + 8 KiB fast NOR_READ */
    wr_le32(req + 0, SC2007_SNOR_EG_START);
    wr_le32(req + 4, live_unit_sz);
    if (lb_call(NKNS_OP_NOR_CRC32, seq++, req, 8, &flags, &rp, &rlen) != NKNS_OK ||
        (flags & NKNS_FLAG_ERR) || rlen != 4u || rd_le32(rp + 0) != eg_unit22_crc) {
        uart_puts("NKNS_SELFTEST:FAIL step=NOR_CRC32\n");
        return NKNS_ERR_VERIFY;
    }
    wr_le32(req + 0, 0u);
    wr_le32(req + 4, 8192u);
    if (lb_call(NKNS_OP_NOR_READ, seq++, req, 8, &flags, &rp, &rlen) != NKNS_OK ||
        (flags & NKNS_FLAG_ERR) || rlen != 8192u || kmemcmp(rp, boot0_copy, 16) != 0) {
        uart_puts("NKNS_SELFTEST:FAIL step=NOR_READ_8K\n");
        return NKNS_ERR_VERIFY;
    }

    /* 5. NOR_ERASE_UNIT negative test on BootFW unit 0 -> DANGER_BLOCKED */
    uint32_t erases_before = snor_stat_erases();
    wr_le32(req + 0, 0u);
    wr_le32(req + 4, 0u);
    wr_le32(req + 8, SNOR_FLAG_ALLOW_TAIL_DANGER);
    if (lb_call(NKNS_OP_NOR_ERASE_UNIT, seq++, req, 12, &flags, &rp, &rlen) != NKNS_OK ||
        !(flags & NKNS_FLAG_ERR) || rlen < 4u || rd_le32(rp) != NKNS_ERR_DANGER ||
        snor_stat_erases() != erases_before) {
        uart_puts("NKNS_SELFTEST:FAIL step=BOOT_DANGER_ERASE\n");
        return NKNS_ERR_VERIFY;
    }
    uart_puts("NKNS_SELFTEST:BOOT_DANGER_ERASE ok status=DANGER_BLOCKED\n");

    /* 6. NOR_ERASE_UNIT negative test on calibration tail without flag -> DANGER_BLOCKED */
    wr_le32(req + 0, tail_unit);
    wr_le32(req + 4, 0u);
    wr_le32(req + 8, 0u);
    if (lb_call(NKNS_OP_NOR_ERASE_UNIT, seq++, req, 12, &flags, &rp, &rlen) != NKNS_OK ||
        !(flags & NKNS_FLAG_ERR) || rlen < 4u || rd_le32(rp) != NKNS_ERR_DANGER ||
        snor_stat_erases() != erases_before) {
        uart_puts("NKNS_SELFTEST:FAIL step=TAIL_DANGER_ERASE\n");
        return NKNS_ERR_VERIFY;
    }
    uart_puts("NKNS_SELFTEST:TAIL_DANGER_ERASE ok status=DANGER_BLOCKED\n");

    /* 7. NOR_ERASE_UNIT negative test on first EG unit (DANGER_BLOCKED if READONLY_NOR, else CRC_MISMATCH) */
    wr_le32(req + 0, boot_units);
    wr_le32(req + 4, eg_unit22_crc ^ 0xA5A5A5A5u);
    wr_le32(req + 8, 0u);
    uint32_t exp_eg_err = NKN_READONLY_NOR ? NKNS_ERR_DANGER : NKNS_ERR_CRC;
    if (lb_call(NKNS_OP_NOR_ERASE_UNIT, seq++, req, 12, &flags, &rp, &rlen) != NKNS_OK ||
        !(flags & NKNS_FLAG_ERR) || rlen < 4u || rd_le32(rp) != exp_eg_err ||
        snor_stat_erases() != erases_before) {
        uart_puts("NKNS_SELFTEST:FAIL step=EG_CRC_MISMATCH\n");
        return NKNS_ERR_VERIFY;
    }
#if NKN_READONLY_NOR
    uart_puts("NKNS_SELFTEST:READONLY_EG_ERASE ok status=DANGER_BLOCKED\n");
#endif

    /* 8. NOR_PROGRAM_PAGE negative test on BootFW offset 0x100 -> DANGER_BLOCKED */
    wr_le32(req + 0, 0x100u);
    wr_le32(req + 4, SNOR_FLAG_ALLOW_TAIL_DANGER);
    wr_le32(req + 8, 0x12345678u);
    if (lb_call(NKNS_OP_NOR_PROGRAM_PAGE, seq++, req, 12, &flags, &rp, &rlen) != NKNS_OK ||
        !(flags & NKNS_FLAG_ERR) || rlen < 4u || rd_le32(rp) != NKNS_ERR_DANGER) {
        uart_puts("NKNS_SELFTEST:FAIL step=BOOT_DANGER_PROGRAM\n");
        return NKNS_ERR_VERIFY;
    }

    /* 9. NAND_INFO + NAND_READ_PHYS(0) + NAND_READ_LOGICAL(0) */
    if (lb_call(NKNS_OP_NAND_INFO, seq++, NULL, 0, &flags, &rp, &rlen) != NKNS_OK ||
        (flags & NKNS_FLAG_ERR) || rlen != 28u) {
        uart_puts("NKNS_SELFTEST:FAIL step=NAND_INFO\n");
        return NKNS_ERR_VERIFY;
    }
    if (rd_le32(rp + 0) != 1u || kmemcmp(rp + 24, "NISI", 4) != 0) {
        uart_puts("NKNS_SELFTEST:FAIL step=NAND_NISI_MAGIC\n");
        return NKNS_ERR_VERIFY;
    }
    wr_le32(req + 0, 0u);
    if (lb_call(NKNS_OP_NAND_READ_PHYS, seq++, req, 4, &flags, &rp, &rlen) != NKNS_OK ||
        (flags & NKNS_FLAG_ERR) || rlen != NAND_PAGE_SIZE ||
        kmemcmp(rp, ".__ANAND_DEVICE_DRIVER_SIG_TJ__.", 32) != 0 ||
        rp[NAND_MAIN_SIZE + 1] != 8u) {
        uart_puts("NKNS_SELFTEST:FAIL step=NAND_READ_PHYS\n");
        return NKNS_ERR_VERIFY;
    }
    wr_le32(req + 0, 0u);
    if (lb_call(NKNS_OP_NAND_READ_LOGICAL, seq++, req, 4, &flags, &rp, &rlen) != NKNS_OK ||
        (flags & NKNS_FLAG_ERR) || rlen != NAND_MAIN_SIZE || kmemcmp(rp, "NISI", 4) != 0) {
        uart_puts("NKNS_SELFTEST:FAIL step=NAND_READ_LOGICAL\n");
        return NKNS_ERR_VERIFY;
    }
    wr_le32(req + 0, 0u);
    wr_le32(req + 4, 2u);
    if (lb_call(NKNS_OP_NAND_READ_PHYS_MULTI, seq++, req, 8, &flags, &rp, &rlen) != NKNS_OK ||
        (flags & NKNS_FLAG_ERR) || rlen != 2u * NAND_PAGE_SIZE ||
        kmemcmp(rp, ".__ANAND_DEVICE_DRIVER_SIG_TJ__.", 32) != 0) {
        uart_puts("NKNS_SELFTEST:FAIL step=NAND_READ_PHYS_MULTI\n");
        return NKNS_ERR_VERIFY;
    }
    wr_le32(req + 0, 0u);
    wr_le32(req + 4, 2u);
    if (lb_call(NKNS_OP_NAND_READ_LOG_MULTI, seq++, req, 8, &flags, &rp, &rlen) != NKNS_OK ||
        (flags & NKNS_FLAG_ERR) || rlen != 2u * NAND_MAIN_SIZE || kmemcmp(rp, "NISI", 4) != 0) {
        uart_puts("NKNS_SELFTEST:FAIL step=NAND_READ_LOG_MULTI\n");
        return NKNS_ERR_VERIFY;
    }
    uart_puts("NKNS_SELFTEST:NAND ok magic=NISI\n");

    /* 10. CARD_INFO */
    if (lb_call(NKNS_OP_CARD_INFO, seq++, NULL, 0, &flags, &rp, &rlen) != NKNS_OK ||
        (flags & NKNS_FLAG_ERR) || rlen != 13u || rd_le32(rp + 0) != 1u || rp[12] != CARD_FS_FAT32) {
        uart_puts("NKNS_SELFTEST:FAIL step=CARD_INFO\n");
        return NKNS_ERR_VERIFY;
    }

    /* 11. MEM_READ valid SNOR window read matches NOR_READ(0, 16) */
    wr_le64(req + 0, SC2007_SNOR_WIN_BASE);
    wr_le32(req + 8, 16u);
    if (lb_call(NKNS_OP_MEM_READ, seq++, req, 12, &flags, &rp, &rlen) != NKNS_OK ||
        (flags & NKNS_FLAG_ERR) || rlen != 16u || kmemcmp(rp, boot0_copy, 16) != 0) {
        uart_puts("NKNS_SELFTEST:FAIL step=MEM_READ_VALID\n");
        return NKNS_ERR_VERIFY;
    }

    /* 12. MEM_READ unmapped physical address 0x50000000 -> FAULT_TRAPPED without crash! */
    uint64_t bad_addr = 0x50000000ULL;
    wr_le64(req + 0, bad_addr);
    wr_le32(req + 8, 4u);
    if (lb_call(NKNS_OP_MEM_READ, seq++, req, 12, &flags, &rp, &rlen) != NKNS_OK ||
        !(flags & NKNS_FLAG_ERR) || rlen != 28u || rd_le32(rp + 0) != NKNS_ERR_FAULT) {
        uart_puts("NKNS_SELFTEST:FAIL step=MEM_READ_FAULT_TRAP\n");
        return NKNS_ERR_VERIFY;
    }
    uint64_t esr = rd_le64(rp + 4);
    uint64_t far = rd_le64(rp + 12);
    uint64_t elr = rd_le64(rp + 20);
    if (esr == 0ULL || far != bad_addr) {
        uart_puts("NKNS_SELFTEST:FAIL step=MEM_READ_FAULT_REGS\n");
        return NKNS_ERR_VERIFY;
    }
    uart_puts("NKNS_SELFTEST:MEM_READ_FAULT ok status=FAULT_TRAPPED esr=0x");
    uart_puthex64(esr);
    uart_puts(" far=0x");
    uart_puthex64(far);
    uart_puts(" elr=0x");
    uart_puthex64(elr);
    uart_puts("\n");

    uart_puts("NKNS_SELFTEST:PASS all=14\n");
    return NKNS_OK;
}
