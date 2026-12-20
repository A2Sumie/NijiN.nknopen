// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"image/color"
	"image/png"
	"strings"
	"testing"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

// usbDebugMockSession simulates CMD 29..33 (MOD_CTL + Card FS Bridge) and
// 0x94F1 WRITE_SCRATCH on top of item6OTASession (supporting both zero-0xF001
// native PTP and 0xF032/0xF033 fallback!).
type usbDebugMockSession struct {
	*item6OTASession

	modState       ModCtlState
	extCfg         [NKNMCtlExtKeyCount]byte
	savedSnapCfg   [48]byte
	clut           [128]uint32
	files          map[string][]byte
	dirs           map[string][]FSEntry
	fsWriteFlags   []uint32
	fsWriteChunks  [][]byte
	corruptReadCRC bool
	lastUnlinkOp   uint32
	lastUnlinkPath string
	fsListPageCap  int // if >0, paginate FS_LIST in slices of this size
	inFlightWrite  map[string][]byte
	modCtlLog      []uint32 // records sub_op calls
	lastBatchFlags uint16
	onModCtl       func(subOp uint32, flags uint16, arg1, arg2 uint32)
}

func newUSBDebugMockSession(nativePTP bool) *usbDebugMockSession {
	base := newItem6OTASession()
	base.enabled = nativePTP
	h := base.readMboxHdr()
	if !nativePTP {
		h.OvlState &^= NKNPrbStPTPExtOn
		base.writeMboxHdr(h)
	}
	// Make patch audit 100% clean by default.
	base.auditReport.ClobberedCount = 0
	base.auditReport.RevertedCount = 0
	base.auditReport.FaultCount = 0
	base.auditReport.OKCount = 2
	base.auditReport.TotalActive = 2
	base.auditReport.Entries = base.auditReport.Entries[:2]
	base.healthReport.NKCRCrashCount = 0

	s := &usbDebugMockSession{
		item6OTASession: base,
		modState: ModCtlState{
			Magic:          NKNMCtlMagic,
			Version:        NKNMCtlVersion,
			StateSize:      uint16(NKNMCtlStateSize),
			BuildTag:       "261214H",
			ActivePatches:  12,
			PatchFailCount: 0,
			LoopTicks:      1024,
			OSDOpen:        0,
			USBConnected:   1,
			USBLiveSpeed:   2,
			SlotChar:       'A',
			CtlFlags:       NKNMCtlStFAutoProbe,
			OSDW:           8,
			OSDH:           4,
			OSDFBVA:        0x0000000E10190000,
			OSDStride:      16,
			StatusMsg:      "READY",
		},
		files:         map[string][]byte{},
		dirs:          map[string][]FSEntry{},
		inFlightWrite: map[string][]byte{},
	}
	// Populate CLUT with known ABGR8888 (0xAABBGGRR) values matching osd_layer1.c:
	// index 0x80 -> R=0xF8, G=0x71, B=0x23, A=0xFF => 0xFF2371F8
	// index 0x81 -> R=0x00, G=0xE5, B=0xFF, A=0x44 => 0x44FFE500 (straight non-premultiplied alpha!)
	s.clut[0] = 0xFF2371F8
	s.clut[1] = 0x44FFE500
	s.clut[127] = 0xFFFFFFFF

	// Populate 8x4 indexed framebuffer with stride=16 at OSDFBVA.
	fb := make([]byte, 4*16)
	fb[0*16+0] = 0x00 // transparent
	fb[0*16+1] = 0x80 // R=0xF8, G=0x71, B=0x23, A=0xFF
	fb[1*16+2] = 0x81 // R=0x00, G=0xE5, B=0xFF, A=0x44
	fb[3*16+7] = 0xFF // white opaque
	s.writeMem(s.modState.OSDFBVA, fb)

	return s
}

func (s *usbDebugMockSession) handleDebugCmd(cmd uint32, arg0, arg1, arg2 uint64, reqPayload []byte) (int32, []byte, bool) {
	switch cmd {
	case NKNPrbCmdModCtl:
		subOp := uint32(arg0 & 0xFFFF)
		flags := uint16((arg0 >> 16) & 0xFFFF)
		s.modCtlLog = append(s.modCtlLog, subOp)
		if s.onModCtl != nil {
			s.onModCtl(subOp, flags, uint32(arg1), uint32(arg2))
		}
		if flags&NKNMCtlFEphemeral != 0 {
			s.modState.CtlFlags |= NKNMCtlStFEphemeral
		}
		switch subOp {
		case NKNMCtlOpGetAll:
			return NKNPrbOK, EncodeModCtlState(&s.modState), true
		case NKNMCtlOpSetKey:
			k := uint16(arg1)
			v := uint16(arg2)
			if int(k) >= NKNMCtlExtKeyCount {
				return NKNPrbErrBadArg, nil, true
			}
			s.extCfg[k] = byte(v)
			if int(k) < NKNMCtlCfgCap {
				s.modState.Cfg[k] = byte(v)
			}
			s.modState.LastActionRC = 0
			return NKNPrbOK, EncodeModCtlState(&s.modState), true
		case NKNMCtlOpSetBatch:
			s.lastBatchFlags = flags
			if flags&NKNMCtlFResetFirst != 0 {
				s.modState.Cfg = [48]byte{}
				s.extCfg = [NKNMCtlExtKeyCount]byte{}
			}
			pairs, err := DecodeModCtlPairs(reqPayload)
			if err != nil || len(pairs) != int(arg1) {
				return NKNPrbErrBadArg, nil, true
			}
			for _, p := range pairs {
				if int(p.Key) >= NKNMCtlExtKeyCount {
					return NKNPrbErrBadArg, nil, true
				}
				s.extCfg[p.Key] = byte(p.Val)
				if int(p.Key) < NKNMCtlCfgCap {
					s.modState.Cfg[p.Key] = byte(p.Val)
				}
			}
			return NKNPrbOK, EncodeModCtlState(&s.modState), true
		case NKNMCtlOpSnapshotSave:
			s.savedSnapCfg = s.modState.Cfg
			s.modState.CtlFlags |= NKNMCtlStFSnapValid
			return NKNPrbOK, EncodeModCtlState(&s.modState), true
		case NKNMCtlOpSnapshotRestore:
			s.modState.Cfg = s.savedSnapCfg
			s.modState.CtlFlags &^= NKNMCtlStFEphemeral
			return NKNPrbOK, EncodeModCtlState(&s.modState), true
		case NKNMCtlOpAction:
			act := uint32(arg1)
			arg := uint32(arg2)
			switch act {
			case NKNMCtlActOSDSet:
				if arg == 2 {
					s.modState.OSDOpen ^= 1
				} else {
					s.modState.OSDOpen = uint8(arg & 1)
				}
			case NKNMCtlActOSDNav:
				s.modState.ActiveTab = uint8((arg >> 8) & 0xFF)
				s.modState.Cursor = uint8(arg & 0xFF)
			case NKNMCtlActResetAll:
				s.modState.Cfg = [48]byte{}
				s.modState.ActivePatches = 0
			case NKNMCtlActOSDClutGet:
				buf := make([]byte, 512)
				for i := 0; i < 128; i++ {
					binary.LittleEndian.PutUint32(buf[i*4:i*4+4], s.clut[i])
				}
				return NKNPrbOK, buf, true
			}
			return NKNPrbOK, EncodeModCtlState(&s.modState), true
		default:
			return NKNPrbErrBadArg, nil, true
		}

	case NKNPrbCmdFSList:
		dir := decodeCStrASCII(reqPayload)
		ents, ok := s.dirs[dir]
		if !ok {
			return NKNPrbErrNotFound, nil, true
		}
		start := int(arg0)
		if start > len(ents) {
			start = len(ents)
		}
		end := len(ents)
		if s.fsListPageCap > 0 && end-start > s.fsListPageCap {
			end = start + s.fsListPageCap
		}
		slice := ents[start:end]
		trunc := uint32(0)
		if end < len(ents) {
			trunc = 1
		}
		hdr := FSListHeader{
			TotalFound: uint32(len(ents)),
			StartIdx:   uint32(start),
			Count:      uint32(len(slice)),
			TotalBytes: NKNPrbFSListHdrSize + uint32(len(slice))*NKNPrbFSEntrySize,
			Truncated:  trunc,
		}
		scratch := make([]byte, 0, hdr.TotalBytes)
		scratch = append(scratch, EncodeFSListHeader(hdr)...)
		for _, e := range slice {
			scratch = append(scratch, EncodeFSEntry(e)...)
		}
		s.writeMem(NKNProbeScratchVA, scratch)
		// Firmware writes full list to SCRATCH and may return 32B header in payload.
		return NKNPrbOK, EncodeFSListHeader(hdr), true

	case NKNPrbCmdFSRead:
		path := decodeCStrASCII(reqPayload)
		data, ok := s.files[path]
		if !ok {
			return NKNPrbErrNotFound, nil, true
		}
		off := uint64(uint32(arg0)) | (uint64(uint32(arg1)) << 32)
		want := uint32(arg2)
		if want > NKNPrbFSChunkMax {
			want = NKNPrbFSChunkMax
		}
		if off >= uint64(len(data)) {
			resp := FSReadResp{BytesRead: 0, EOF: 1, CRC32: 0, CachedFD: 1}
			return NKNPrbOK, EncodeFSReadResp(resp), true
		}
		rem := uint64(len(data)) - off
		n := uint32(rem)
		if n > want {
			n = want
		}
		chunk := data[off : off+uint64(n)]
		s.writeMem(NKNProbeScratchVA, chunk)
		crc := crc32.ChecksumIEEE(chunk)
		if s.corruptReadCRC {
			crc ^= 0x00FF00FF
		}
		eof := uint32(0)
		if off+uint64(n) >= uint64(len(data)) {
			eof = 1
		}
		cached := uint32(0)
		if off > 0 {
			cached = 1
		}
		resp := FSReadResp{BytesRead: n, EOF: eof, CRC32: crc, CachedFD: cached}
		return NKNPrbOK, EncodeFSReadResp(resp), true

	case NKNPrbCmdFSWrite:
		path := decodeCStrASCII(reqPayload)
		flags := uint32(arg0)
		dataLen := uint32(arg1)
		if dataLen > NKNPrbFSChunkMax {
			return NKNPrbErrBadArg, nil, true
		}
		chunk := s.readMem(NKNProbeScratchVA, dataLen)
		s.fsWriteFlags = append(s.fsWriteFlags, flags)
		s.fsWriteChunks = append(s.fsWriteChunks, append([]byte(nil), chunk...))
		if flags&NKNPrbFSWriteFCreate != 0 {
			s.inFlightWrite[path] = append([]byte(nil), chunk...)
		} else {
			s.inFlightWrite[path] = append(s.inFlightWrite[path], chunk...)
		}
		// Single-chunk CREATE (without APPEND) or final chunk (flags==0) commits the file.
		if flags&NKNPrbFSWriteFAppend == 0 {
			s.files[path] = append([]byte(nil), s.inFlightWrite[path]...)
			delete(s.inFlightWrite, path)
		}
		var wrBuf [4]byte
		binary.LittleEndian.PutUint32(wrBuf[:], dataLen)
		return NKNPrbOK, wrBuf[:], true

	case NKNPrbCmdFSUnlink:
		s.lastUnlinkOp = uint32(arg0)
		s.lastUnlinkPath = decodeCStrASCII(reqPayload)
		if s.lastUnlinkOp == NKNPrbFSUnlinkDelete {
			delete(s.files, s.lastUnlinkPath)
		} else if s.lastUnlinkOp == NKNPrbFSUnlinkMkdir {
			s.dirs[s.lastUnlinkPath] = []FSEntry{}
		}
		return NKNPrbOK, nil, true
	}
	return 0, nil, false
}

func (s *usbDebugMockSession) Exec(c cmds.Command) (transport.Result, error) {
	// Intercept native PTP 0x94F0 MBOX_EXEC, 0x94F1 MBOX_EXEC, and 0x94F1 WRITE_SCRATCH.
	if c.Wire.Code == NKNPTPOpIn && s.enabled && len(c.Wire.Params) > 0 && c.Wire.Params[0] == NKNPTPInMboxExec {
		cmdID := c.Wire.Params[1]
		if cmdID >= NKNPrbCmdModCtl && cmdID <= NKNPrbCmdFSUnlink {
			s.op94F0Calls++
			h := s.readMboxHdr()
			h.Cmd = cmdID
			h.ReqSeq++
			h.AckSeq = h.ReqSeq
			st, pay, _ := s.handleDebugCmd(cmdID, uint64(c.Wire.Params[2]), uint64(c.Wire.Params[3]), uint64(c.Wire.Params[4]), nil)
			h.Status = st
			h.RespLen = uint32(len(pay))
			s.writeMboxHdr(h)
			if len(pay) > 0 {
				s.writeMem(NKNProbeMboxVA+MboxOffPayload, pay)
			}
			out := make([]byte, int(NKNProbeMboxHdrSize)+len(pay))
			copy(out[:NKNProbeMboxHdrSize], EncodeProbeMailboxHeader(h))
			copy(out[NKNProbeMboxHdrSize:], pay)
			params := []uint32{uint32(len(out)), uint32(h.Status), h.RespLen}
			eff, ok := ptp.CheckResponse(NKNPTPOpIn, ptp.RCOK, params, false)
			return transport.Result{OK: ok, Code: eff, Params: params, Data: out}, nil
		}
	}
	if c.Wire.Code == NKNPTPOpOut && s.enabled && len(c.Wire.Params) > 0 {
		sub := c.Wire.Params[0]
		payload := c.Data
		if len(payload) == 0 {
			payload = c.Wire.Payload
		}
		if sub == NKNPTPOutWriteScratch {
			s.op94F1Calls++
			off := c.Wire.Params[1]
			s.writeMem(NKNProbeScratchVA+uint64(off), payload)
			params := []uint32{uint32(len(payload))}
			eff, ok := ptp.CheckResponse(NKNPTPOpOut, ptp.RCOK, params, false)
			return transport.Result{OK: ok, Code: eff, Params: params}, nil
		}
		if sub == NKNPTPOutMboxExec {
			cmdID := c.Wire.Params[1]
			if cmdID >= NKNPrbCmdModCtl && cmdID <= NKNPrbCmdFSUnlink {
				s.op94F1Calls++
				h := s.readMboxHdr()
				h.Cmd = cmdID
				h.ReqLen = uint32(len(payload))
				h.ReqSeq++
				h.AckSeq = h.ReqSeq
				st, pay, _ := s.handleDebugCmd(cmdID, uint64(c.Wire.Params[2]), uint64(c.Wire.Params[3]), uint64(c.Wire.Params[4]), payload)
				h.Status = st
				h.RespLen = uint32(len(pay))
				s.writeMboxHdr(h)
				if len(pay) > 0 {
					s.writeMem(NKNProbeMboxVA+MboxOffPayload, pay)
				}
				params := []uint32{uint32(h.Status), h.RespLen, h.AckSeq}
				eff, ok := ptp.CheckResponse(NKNPTPOpOut, ptp.RCOK, params, false)
				return transport.Result{OK: ok, Code: eff, Params: params}, nil
			}
		}
	}
	// Intercept 0xF033 req_seq write for fallback mailbox dispatch of CMD 29..33.
	if c.Wire.Code == 0x94fe && len(c.Wire.Params) >= 4 && c.Wire.Params[0] == 0xf033 {
		va := uint64(c.Wire.Params[1]) | (uint64(c.Wire.Params[2]) << 32)
		if va == NKNProbeMboxVA+MboxOffReqSeq {
			res, err := s.item6OTASession.Exec(c)
			h := s.readMboxHdr()
			if h.Cmd >= NKNPrbCmdModCtl && h.Cmd <= NKNPrbCmdFSUnlink {
				var reqPay []byte
				if h.ReqLen > 0 {
					reqPay = s.readMem(NKNProbeMboxVA+MboxOffPayload, h.ReqLen)
				}
				st, pay, _ := s.handleDebugCmd(h.Cmd, h.Arg0, h.Arg1, h.Arg2, reqPay)
				h.Status = st
				h.RespLen = uint32(len(pay))
				h.AckSeq = h.ReqSeq
				s.writeMboxHdr(h)
				if len(pay) > 0 {
					s.writeMem(NKNProbeMboxVA+MboxOffPayload, pay)
				}
			}
			return res, err
		}
	}
	return s.item6OTASession.Exec(c)
}

func TestModCtlAndFSWireCodecsRoundTrip(t *testing.T) {
	in := &ModCtlState{
		BuildTag:        "261214H",
		ActivePatches:   17,
		PatchFailCount:  1,
		LoopTicks:       99999,
		OSDOpen:         1,
		ActiveTab:       3,
		Cursor:          5,
		PickerOpen:      0,
		USBConnected:    1,
		USBLiveSpeed:    2,
		SlotChar:        'A',
		CtlFlags:        NKNMCtlStFEphemeral | NKNMCtlStFSnapValid | NKNMCtlStFAutoProbe,
		OGActiveMask:    0x7,
		OGLivePack:      0x041E0241,
		VLogHitsPack:    (12 & 0xFFF) | ((34 & 0xFFF) << 12) | (5 << 24),
		HEIFHits:        9,
		HEIFRICCHits:    7,
		HEIFHSFCFB:      2,
		BHEQWBHits:      11,
		CMOSAltFlips:    14,
		CMOSSlvsAborted: 0,
		RawPrePack:      2 | (8 << 8) | (120 << 16),
		CHSpeedMs:       33,
		ETTRExif6th:     -6,
		DXDetected:      1,
		OSDFBSlot:       1,
		OSDW:            800,
		OSDH:            500,
		OSDFBVA:         0x0000000E11223340,
		OSDStride:       832,
		LogDumps:        3,
		MemDumps:        4,
		FilesPack:       12 | (4 << 16) | (6 << 24),
		LastActionRC:    0,
		StatusMsg:       "ALL SYSTEMS GREEN",
	}
	in.Cfg[7] = 4  // opengate=all
	neg6 := int8(-6)
	in.Cfg[27] = byte(neg6)
	in.Cfg[42] = 1 // sdr_heif=on
	in.Cfg[43] = 1 // vlog=log3g10

	raw := EncodeModCtlState(in)
	if len(raw) != int(NKNMCtlStateSize) {
		t.Fatalf("ModCtlState encoded len=%d want %d", len(raw), NKNMCtlStateSize)
	}
	// Verify frozen offsets from nknprobe_abi.h _Static_asserts.
	if raw[0x2C+7] != 4 || raw[0x2C+42] != 1 || raw[0x2C+43] != 1 {
		t.Fatalf("ModCtlState cfg offset 0x2C mismatch")
	}
	if binary.LittleEndian.Uint32(raw[0x5C:0x60]) != 0x7 {
		t.Fatalf("ModCtlState og_active_mask offset 0x5C mismatch")
	}
	if binary.LittleEndian.Uint64(raw[0x90:0x98]) != 0x0000000E11223340 {
		t.Fatalf("ModCtlState osd_fb_va offset 0x90 mismatch")
	}
	if !strings.HasPrefix(string(raw[0xB0:]), "ALL SYSTEMS GREEN") {
		t.Fatalf("ModCtlState status_msg offset 0xB0 mismatch")
	}

	out, err := DecodeModCtlState(raw)
	if err != nil {
		t.Fatalf("DecodeModCtlState: %v", err)
	}
	if out.BuildTag != "261214H" || out.ETTRExif6th != -6 || out.OSDFBVA != in.OSDFBVA || !out.Ephemeral || !out.SnapValid || !out.AutoProbe {
		t.Fatalf("ModCtlState round-trip mismatch: %+v", out)
	}
	m1, lut15, mdta := out.VLogHits()
	if m1 != 12 || lut15 != 34 || mdta != 5 {
		t.Fatalf("VLogHits() = (%d,%d,%d) want (12,34,5)", m1, lut15, mdta)
	}
	ph, cnt, ev := out.RawPreInfo()
	if ph != 2 || cnt != 8 || ev != 120 {
		t.Fatalf("RawPreInfo() = (%d,%d,%d) want (2,8,120)", ph, cnt, ev)
	}

	// FS headers / entries / read resp round-trip.
	lhRaw := EncodeFSListHeader(FSListHeader{TotalFound: 5, StartIdx: 2, Count: 3, Truncated: 1})
	if len(lhRaw) != 32 {
		t.Fatalf("FSListHeader len=%d want 32", len(lhRaw))
	}
	lh, err := DecodeFSListHeader(lhRaw)
	if err != nil || lh.TotalFound != 5 || lh.Count != 3 || lh.Truncated != 1 {
		t.Fatalf("FSListHeader round-trip mismatch: err=%v hdr=%+v", err, lh)
	}

	entRaw := EncodeFSEntry(FSEntry{Size: 12345, Attr: NKNPrbFSEntDir, IsDir: true, Name: "DCIM"})
	if len(entRaw) != 40 {
		t.Fatalf("FSEntry len=%d want 40", len(entRaw))
	}
	ent, err := DecodeFSEntry(entRaw)
	if err != nil || !ent.IsDir || ent.Name != "DCIM" || ent.Size != 12345 {
		t.Fatalf("FSEntry round-trip mismatch: err=%v ent=%+v", err, ent)
	}

	rrRaw := EncodeFSReadResp(FSReadResp{BytesRead: 61440, EOF: 0, CRC32: 0xDEADBEEF, CachedFD: 1})
	if len(rrRaw) != 16 {
		t.Fatalf("FSReadResp len=%d want 16", len(rrRaw))
	}
	rr, err := DecodeFSReadResp(rrRaw)
	if err != nil || rr.BytesRead != 61440 || rr.CRC32 != 0xDEADBEEF || rr.CachedFD != 1 {
		t.Fatalf("FSReadResp round-trip mismatch: err=%v rr=%+v", err, rr)
	}
}

func TestModCtlKeyTableParsingAndNKDLEvents(t *testing.T) {
	if len(ModCtlKeyTable) != NKNMCtlExtKeyCount {
		t.Fatalf("ModCtlKeyTable len=%d want %d", len(ModCtlKeyTable), NKNMCtlExtKeyCount)
	}
	for i, spec := range ModCtlKeyTable {
		if int(spec.Index) != i {
			t.Fatalf("ModCtlKeyTable[%d].Index = %d", i, spec.Index)
		}
	}
	cases := []struct {
		expr    string
		wantKey uint16
		wantVal uint16
	}{
		{"rawpre=16", 0, 5},
		{"nef_qual=128k", 3, 7},
		{"nef_qual=1.2m", 3, 13},
		{"nef_qual=q100", 3, 3},
		{"nef_size=1080p", 4, 3},
		{"opengate=8k32", 7, 1},
		{"opengate=all50", 7, 5},
		{"desqueeze=1.33x", 28, 2},
		{"desqueeze=1.50x", 28, 3},
		{"desqueeze=2.00x", 28, 6},
		{"hcg=iso800", 33, 3},
		{"hcg=lcg", 33, 8},
		{"bheq=equalize", 34, 2},
		{"alt=pair", 35, 1},
		{"timing=fast", 36, 2},
		{"portrait=cw90", 39, 3},
		{"portrait=ccw90", 39, 4},
		{"sdr_heif=on", 42, 1},
		{"vlog=log3g10", 43, 1},
		{"vlog=dlog2", 43, 12},
		{"vlog=15", 43, 15},
		{"flash_fec=-6", 27, 0xFA},
		{"42=1", 42, 1},
		// Wave-3/4 CMD 29 virtual keys 48..53 (nknmod_main.c:6971-6999).
		{"ui_lang=zh", 48, 2},
		{"gyro_mode=all", 49, 3},
		{"ibis_comp=ibis", 50, 1},
		{"gyro_ibis_comp=raw", 50, 0},
		{"pb_bkt_shortcut=on", 51, 1},
		{"native_ui=on", 52, 1},
		{"live_synth_mode=live_comp", 53, 2},
		{"live_synth_mode=hdr", 53, 6},
		{"53=5", 53, 5},
		// Wave-5 & Custom Cinema FPS virtual keys 54..58.
		{"shutter_angle=180", 54, 5},
		{"shutter_angle=270", 54, 7},
		{"lv_boost=+2ev", 55, 1},
		{"lv_boost=4ev", 55, 2},
		{"uvc_comp=on", 56, 1},
		{"usb_rec=cardless", 57, 1},
		{"host_ssd=direct_ssd", 57, 3},
		{"custom_fps=off", 58, 0},
		{"custom_fps=24.5p", 58, 1},
		{"cinema_fps=1.5x", 58, 1},
		{"58=1", 58, 1},
	}
	for _, tc := range cases {
		p, _, err := ParseModCtlKeyVal(tc.expr)
		if err != nil || p.Key != tc.wantKey || p.Val != tc.wantVal {
			t.Fatalf("ParseModCtlKeyVal(%q) = (%+v, %v), want key=%d val=%d", tc.expr, p, err, tc.wantKey, tc.wantVal)
		}
	}
	// Error message must reflect dynamic upper bound (0..58), not stale 0..53.
	if _, _, err := ParseModCtlKeyVal("nonexistent_key=1"); err == nil || !strings.Contains(err.Error(), "0..58") {
		t.Fatalf("expected unknown key error mentioning 0..58, got %v", err)
	}

	// Verify NKDL 0x1E (USB_ATTACH) & 0x1F (MOD_CTL) decoders in cmos_diag_cfg.go.
	if NKDLEventName(NKDLEvtUSBAttach) != "USB_ATTACH" || NKDLEventName(NKDLEvtModCtl) != "MOD_CTL" {
		t.Fatalf("unexpected NKDL names: %q %q", NKDLEventName(NKDLEvtUSBAttach), NKDLEventName(NKDLEvtModCtl))
	}
	d1e := FormatNKDLEventDetail(NKDLEvtUSBAttach, 1|(2<<4)|(1<<8), 0)
	if !strings.Contains(d1e, "speed=SS(2)") || !strings.Contains(d1e, "probe_ok=1") {
		t.Fatalf("NKDL USB_ATTACH detail unexpected: %s", d1e)
	}
	d1f := FormatNKDLEventDetail(NKDLEvtModCtl, uint64(NKNMCtlOpSetKey)|(42<<8)|(1<<16), 1)
	if !strings.Contains(d1f, "SET_KEY") || !strings.Contains(d1f, "key=42") || !strings.Contains(d1f, "ephem=1") {
		t.Fatalf("NKDL MOD_CTL detail unexpected: %s", d1f)
	}
}

func TestProbeClientModCtlAndOSDGrabPNG(t *testing.T) {
	sess := newUSBDebugMockSession(true)
	cli := NewProbeClientMaint(sess, &cmds.Builder{}, true)
	cli.PollInterval = time.Millisecond
	cli.DisableInitialWait = true

	// Snapshot save -> set batch -> verify -> restore.
	if _, err := cli.ModCtlSnapshotSave(); err != nil {
		t.Fatalf("ModCtlSnapshotSave: %v", err)
	}
	st, err := cli.ModCtlSetBatch([]ModCtlPair{{Key: 42, Val: 1}, {Key: 43, Val: 1}}, NKNMCtlFEphemeral|NKNMCtlFResetFirst)
	if err != nil {
		t.Fatalf("ModCtlSetBatch: %v", err)
	}
	if st.Cfg[42] != 1 || st.Cfg[43] != 1 || !st.Ephemeral {
		t.Fatalf("ModCtlSetBatch state mismatch: cfg42=%d cfg43=%d ephem=%v", st.Cfg[42], st.Cfg[43], st.Ephemeral)
	}
	// Wave-3/4 virtual CMD 29 keys 48..53 succeed through ModCtlSetKey and ModCtlSetBatch.
	if _, err := cli.ModCtlSetKey(49, 3, NKNMCtlFEphemeral); err != nil {
		t.Fatalf("ModCtlSetKey(gyro_mode=all): %v", err)
	}
	if _, err := cli.ModCtlSetKey(53, 6, NKNMCtlFEphemeral); err != nil {
		t.Fatalf("ModCtlSetKey(live_synth_mode=hdr): %v", err)
	}
	if sess.extCfg[49] != 3 || sess.extCfg[53] != 6 {
		t.Fatalf("virtual keys 49/53 not received by mock: %d/%d", sess.extCfg[49], sess.extCfg[53])
	}
	if _, err := cli.ModCtlSetKey(uint16(NKNMCtlExtKeyCount), 0, 0); err == nil {
		t.Fatalf("expected out-of-range error for key %d", NKNMCtlExtKeyCount)
	}
	st, err = cli.ModCtlSnapshotRestore()
	if err != nil {
		t.Fatalf("ModCtlSnapshotRestore: %v", err)
	}
	if st.Cfg[42] != 0 || st.Cfg[43] != 0 || st.Ephemeral {
		t.Fatalf("ModCtlSnapshotRestore did not revert state: cfg42=%d ephem=%v", st.Cfg[42], st.Ephemeral)
	}

	// GrabOSDToPNG with openIfClosed=true must open OSD, fetch CLUT, read FB, and decode ABGR->NRGBA PNG!
	pngBytes, grabSt, err := cli.GrabOSDToPNG(true)
	if err != nil {
		t.Fatalf("GrabOSDToPNG: %v", err)
	}
	if grabSt.OSDOpen != 1 {
		t.Fatalf("GrabOSDToPNG did not open closed OSD")
	}
	if sess.f001Calls != 0 {
		t.Fatalf("expected ZERO 0xF001 maint calls on native PTP, got %d", sess.f001Calls)
	}
	img, err := png.Decode(bytes.NewReader(pngBytes))
	if err != nil {
		t.Fatalf("png.Decode: %v", err)
	}
	if img.Bounds().Dx() != 8 || img.Bounds().Dy() != 4 {
		t.Fatalf("decoded PNG size=%v want 8x4", img.Bounds())
	}
	// Pixel (0,0) = 0x00 -> transparent
	if got := color.NRGBAModel.Convert(img.At(0, 0)).(color.NRGBA); got != (color.NRGBA{0, 0, 0, 0}) {
		t.Fatalf("px(0,0)=%+v want transparent", got)
	}
	// Pixel (1,0) = 0x80 -> ABGR 0xFF2371F8 => R=0xF8, G=0x71, B=0x23, A=0xFF
	if got := color.NRGBAModel.Convert(img.At(1, 0)).(color.NRGBA); got != (color.NRGBA{0xF8, 0x71, 0x23, 0xFF}) {
		t.Fatalf("px(1,0)=%+v want {F8 71 23 FF} (ABGR->NRGBA)", got)
	}
	// Pixel (2,1) = 0x81 -> ABGR 0x44FFE500 => R=0x00, G=0xE5, B=0xFF, A=0x44 (straight alpha!)
	if got := color.NRGBAModel.Convert(img.At(2, 1)).(color.NRGBA); got != (color.NRGBA{0x00, 0xE5, 0xFF, 0x44}) {
		t.Fatalf("px(2,1)=%+v want {00 E5 FF 44} (straight alpha)", got)
	}
	// Pixel (7,3) = 0xFF -> white opaque
	if got := color.NRGBAModel.Convert(img.At(7, 3)).(color.NRGBA); got != (color.NRGBA{0xFF, 0xFF, 0xFF, 0xFF}) {
		t.Fatalf("px(7,3)=%+v want white", got)
	}
}

func TestProbeClientFSBridgePaginationChunkingCRCAndFallback(t *testing.T) {
	for _, nativePTP := range []bool{true, false} {
		name := "native_ptp"
		if !nativePTP {
			name = "mailbox_fallback"
		}
		t.Run(name, func(t *testing.T) {
			sess := newUSBDebugMockSession(nativePTP)
			sess.fsListPageCap = 2
			sess.dirs["A:\\"] = []FSEntry{
				{Name: "DCIM", IsDir: true, Attr: NKNPrbFSEntDir},
				{Name: "NKNMOD.BIN", Size: 204800},
				{Name: "NKNMOD.CFG", Size: 60},
				{Name: "NKNPROBE.BIN", Size: 49152},
				{Name: "NKNLOG", IsDir: true, Attr: NKNPrbFSEntDir},
			}
			cli := NewProbeClientMaint(sess, &cmds.Builder{}, true)
			cli.PollInterval = time.Millisecond
			cli.DisableInitialWait = true

			// 1. FSList auto-pagination (5 entries across 3 pages of 2).
			ents, err := cli.FSList("A:\\")
			if err != nil {
				t.Fatalf("FSList: %v", err)
			}
			if len(ents) != 5 || ents[0].Name != "DCIM" || !ents[0].IsDir || ents[4].Name != "NKNLOG" {
				t.Fatalf("FSList paginated mismatch: %+v", ents)
			}

			// 2. Single-chunk FSWriteFile (<= 60 KiB) -> flags = CREATE only!
			small := bytes.Repeat([]byte("Z8TEST"), 100)
			if err := cli.FSWriteFile("A:\\SMALL.BIN", small, nil); err != nil {
				t.Fatalf("FSWriteFile(small): %v", err)
			}
			if len(sess.fsWriteFlags) != 1 || sess.fsWriteFlags[0] != NKNPrbFSWriteFCreate {
				t.Fatalf("single-chunk flags = %v, want [CREATE]", sess.fsWriteFlags)
			}

			// 3. Multi-chunk FSWriteFile (150 KiB = 3 chunks: 60K + 60K + 30K) ->
			//    CREATE|APPEND -> APPEND -> 0!
			sess.fsWriteFlags = nil
			big := make([]byte, 150*1024)
			for i := range big {
				big[i] = byte((i*31 + 7) & 0xFF)
			}
			if err := cli.FSWriteFile("A:\\BIG.BIN", big, nil); err != nil {
				t.Fatalf("FSWriteFile(big): %v", err)
			}
			wantFlags := []uint32{NKNPrbFSWriteFCreate | NKNPrbFSWriteFAppend, NKNPrbFSWriteFAppend, 0}
			if len(sess.fsWriteFlags) != len(wantFlags) {
				t.Fatalf("multi-chunk flags len=%d (%v), want %v", len(sess.fsWriteFlags), sess.fsWriteFlags, wantFlags)
			}
			for i := range wantFlags {
				if sess.fsWriteFlags[i] != wantFlags[i] {
					t.Fatalf("chunk[%d] flags=0x%x want 0x%x", i, sess.fsWriteFlags[i], wantFlags[i])
				}
			}

			// 4. Multi-chunk FSReadFile (streams 60 KiB chunks + verifies IEEE CRC-32).
			got, err := cli.FSReadFile("A:\\BIG.BIN", nil)
			if err != nil {
				t.Fatalf("FSReadFile(big): %v", err)
			}
			if !bytes.Equal(got, big) {
				t.Fatalf("FSReadFile byte mismatch: got %dB want %dB", len(got), len(big))
			}

			// 5. Corrupt CRC-32 must fail loudly!
			sess.corruptReadCRC = true
			if _, err := cli.FSReadFile("A:\\SMALL.BIN", nil); err == nil || !strings.Contains(err.Error(), "CRC-32 mismatch") {
				t.Fatalf("expected CRC-32 mismatch error, got %v", err)
			}
			sess.corruptReadCRC = false

			// 6. FSMkdir & FSDelete.
			if err := cli.FSMkdir("A:\\TESTDIR"); err != nil || sess.lastUnlinkOp != NKNPrbFSUnlinkMkdir || sess.lastUnlinkPath != "A:\\TESTDIR" {
				t.Fatalf("FSMkdir failed: err=%v op=%d path=%q", err, sess.lastUnlinkOp, sess.lastUnlinkPath)
			}
			if err := cli.FSDelete("A:\\SMALL.BIN"); err != nil || sess.lastUnlinkOp != NKNPrbFSUnlinkDelete {
				t.Fatalf("FSDelete failed: err=%v op=%d", err, sess.lastUnlinkOp)
			}
			if _, still := sess.files["A:\\SMALL.BIN"]; still {
				t.Fatal("FSDelete did not remove file")
			}

			if nativePTP && sess.f001Calls != 0 {
				t.Fatalf("native PTP mode emitted %d 0xF001 calls (want 0)", sess.f001Calls)
			}
		})
	}
}
