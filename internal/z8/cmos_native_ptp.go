// SPDX-License-Identifier: Apache-2.0
// Clean-room host transport for Nikon Z 8 (v3.12) NKNPROBE.BIN native PTP
// vendor extension (0x94F0 Data-IN / 0x94F1 Data-OUT, zero 0xF001 Maintenance
// Mode, zero LiveView/Sensor VD pause).
//
// Zero camera firmware bytes are included. All opcodes, subcmds, and 64-byte
// nknptp_info_t wire offsets match firmware/nknmod/nknprobe_abi.h byte-for-byte.
package z8

import (
	"encoding/binary"
	"fmt"

	"nknopen/internal/cmds"
	"nknopen/internal/propkey"
	"nknopen/internal/ptp"
)

// Frozen native PTP vendor extension constants (firmware/nknmod/nknprobe_abi.h).
const (
	NKNPTPOpIn         uint16 = 0x94F0 // dir=1 Cam->Host, mode_flags=0 (zero 0xF001!)
	NKNPTPOpOut        uint16 = 0x94F1 // dir=2 Host->Cam, mode_flags=0 (zero 0xF001!)
	NKNPTPInfoMagic    uint32 = 0x504E4B4E // "NKNP" LE
	NKNPTPABIVersion   uint16 = 1
	NKNPTPInfoSize     uint32 = 64
	NKNPTPMaxXfer      uint32 = 0x00040000 // 256 KiB
	NKNPTPMMIOFaultW   uint32 = 0xDEADFA17
	NKNMemMaxChunk     uint32 = 61440 // 60 KiB per 0x94F0/0x94F1 READ_MEM/WRITE_MEM/OTA_CHUNK
	NKNMemDefaultChunk uint32 = 32768 // 32 KiB default chunk for macOS icusb reliability
)

// Flags for 0x94F0 READ_MEM (p5) and 0x94F1 WRITE_MEM (p4).
const (
	NKNMemFlagMMIO32       uint32 = 1 << 0
	NKNMemFlagDCacheClnInv uint32 = 1 << 1
	NKNMemFlagICacheInv    uint32 = 1 << 2
	NKNMemFlagAllowDRAM    uint32 = 1 << 3
	NKNMemFlagAllowCodeRW  uint32 = 1 << 4
	NKNMemFlagAllowMMIOW   uint32 = 1 << 5
)

// 0x94F0 (NKNPTP_OP_IN) subcommands.
const (
	NKNPTPInInfo            uint32 = 0x00
	NKNPTPInReadMem         uint32 = 0x01
	NKNPTPInMboxExec        uint32 = 0x02
	NKNPTPInReadNKDL        uint32 = 0x03
	NKNPTPInReadJobOut      uint32 = 0x04
	NKNPTPInReadRing        uint32 = 0x05
	NKNPTPInReadMboxPayload uint32 = 0x06
	NKNPTPInAuditPatches    uint32 = 0x07
	NKNPTPInHealth          uint32 = 0x08
	NKNPTPInReadNKCR        uint32 = 0x09
)

// 0x94F1 (NKNPTP_OP_OUT) subcommands.
const (
	NKNPTPOutWriteMem     uint32 = 0x01
	NKNPTPOutWriteJobIn   uint32 = 0x02
	NKNPTPOutMboxExec     uint32 = 0x03
	NKNPTPOutWriteScratch uint32 = 0x04
	NKNPTPOutOTABegin     uint32 = 0x05
	NKNPTPOutOTAChunk     uint32 = 0x06
	NKNPTPOutOTACommit    uint32 = 0x07
	NKNPTPOutOTAAbort     uint32 = 0x08
)

// NativePTPInfo decodes the 64-byte nknptp_info_t returned by 0x94F0(0x00).
type NativePTPInfo struct {
	Magic        uint32 `json:"magic"`
	ABIVersion   uint16 `json:"abi_version"`
	ProbeABI     uint16 `json:"probe_abi"`
	OvlState     uint32 `json:"ovl_state"`
	PTPCalls     uint32 `json:"ptp_calls"`
	MboxVA       uint64 `json:"mbox_va"`
	RingVA       uint64 `json:"ring_va"`
	NKDLVA       uint64 `json:"nkdl_va"`
	JobInVA      uint64 `json:"job_in_va"`
	JobOutVA     uint64 `json:"job_out_va"`
	NKDLEvtTotal uint32 `json:"nkdl_evt_total"`
	JobStatePack uint32 `json:"job_state_pack"`
	JobState     uint32 `json:"job_state"`
	JobStepsDone uint32 `json:"job_steps_done"`
	JobStepCount uint32 `json:"job_step_count"`
}

// EncodeNativePTPInfo serializes a NativePTPInfo to exact 64 B LE (for tests).
func EncodeNativePTPInfo(in NativePTPInfo) []byte {
	buf := make([]byte, NKNPTPInfoSize)
	le := binary.LittleEndian
	magic := in.Magic
	if magic == 0 {
		magic = NKNPTPInfoMagic
	}
	abi := in.ABIVersion
	if abi == 0 {
		abi = NKNPTPABIVersion
	}
	pabi := in.ProbeABI
	if pabi == 0 {
		pabi = uint16(NKNProbeABIVersion)
	}
	le.PutUint32(buf[0x00:], magic)
	le.PutUint16(buf[0x04:], abi)
	le.PutUint16(buf[0x06:], pabi)
	le.PutUint32(buf[0x08:], in.OvlState)
	le.PutUint32(buf[0x0C:], in.PTPCalls)
	le.PutUint64(buf[0x10:], in.MboxVA)
	le.PutUint64(buf[0x18:], in.RingVA)
	le.PutUint64(buf[0x20:], in.NKDLVA)
	le.PutUint64(buf[0x28:], in.JobInVA)
	le.PutUint64(buf[0x30:], in.JobOutVA)
	le.PutUint32(buf[0x38:], in.NKDLEvtTotal)
	pack := in.JobStatePack
	if pack == 0 && (in.JobState != 0 || in.JobStepsDone != 0 || in.JobStepCount != 0) {
		pack = (in.JobState & 0xFF) | ((in.JobStepsDone & 0xFFF) << 8) | ((in.JobStepCount & 0xFFF) << 20)
	}
	le.PutUint32(buf[0x3C:], pack)
	return buf
}

// DecodeNativePTPInfo parses a 64-byte nknptp_info_t response from 0x94F0(0x00).
func DecodeNativePTPInfo(raw []byte) (NativePTPInfo, error) {
	if len(raw) < int(NKNPTPInfoSize) {
		return NativePTPInfo{}, fmt.Errorf("nknptp_info too short: %dB < %dB", len(raw), NKNPTPInfoSize)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x00:0x04])
	if magic != NKNPTPInfoMagic {
		return NativePTPInfo{}, fmt.Errorf("nknptp_info bad magic 0x%08x (want 0x%08x \"NKNP\")", magic, NKNPTPInfoMagic)
	}
	abi := le.Uint16(raw[0x04:0x06])
	if abi != NKNPTPABIVersion {
		return NativePTPInfo{}, fmt.Errorf("nknptp_info unsupported abi_version %d (want %d)", abi, NKNPTPABIVersion)
	}
	pack := le.Uint32(raw[0x3C:0x40])
	return NativePTPInfo{
		Magic:        magic,
		ABIVersion:   abi,
		ProbeABI:     le.Uint16(raw[0x06:0x08]),
		OvlState:     le.Uint32(raw[0x08:0x0C]),
		PTPCalls:     le.Uint32(raw[0x0C:0x10]),
		MboxVA:       le.Uint64(raw[0x10:0x18]),
		RingVA:       le.Uint64(raw[0x18:0x20]),
		NKDLVA:       le.Uint64(raw[0x20:0x28]),
		JobInVA:      le.Uint64(raw[0x28:0x30]),
		JobOutVA:     le.Uint64(raw[0x30:0x38]),
		NKDLEvtTotal: le.Uint32(raw[0x38:0x3C]),
		JobStatePack: pack,
		JobState:     pack & 0xFF,
		JobStepsDone: (pack >> 8) & 0xFFF,
		JobStepCount: (pack >> 20) & 0xFFF,
	}, nil
}

func nknPTPInCmd(b *cmds.Builder, params ...uint32) cmds.Command {
	c := b.Raw(NKNPTPOpIn, params, nil)
	c.Danger = false
	c.Msg = propkey.DataToRead(NKNPTPOpIn, 0, params...)
	return c
}

func nknPTPOutCmd(b *cmds.Builder, payload []byte, params ...uint32) cmds.Command {
	c := b.Raw(NKNPTPOpOut, params, payload)
	c.Danger = false
	c.Msg = propkey.DataToWrite(NKNPTPOpOut, payload, params...)
	return c
}

type nativePTPState uint8

const (
	nativePTPUnknown nativePTPState = iota
	nativePTPAvailable
	nativePTPUnavailable
)

// ProbeNativePTP executes the zero-side-effect 0x94F0(NKNPTP_IN_INFO) probe
// outside 0xF001 to detect whether NKNPROBE.BIN's native PTP extension is live.
func (c *ProbeClient) ProbeNativePTP() (NativePTPInfo, bool) {
	if c.DisableNativePTP {
		c.nativePTP = nativePTPUnavailable
		return NativePTPInfo{}, false
	}
	res, err := c.sess.Exec(nknPTPInCmd(c.b, NKNPTPInInfo))
	if err != nil || !res.OK || res.Code != ptp.RCOK {
		c.nativePTP = nativePTPUnavailable
		return NativePTPInfo{}, false
	}
	info, derr := DecodeNativePTPInfo(res.Data)
	if derr != nil || (info.OvlState&NKNPrbStPTPExtOn) == 0 {
		c.nativePTP = nativePTPUnavailable
		return NativePTPInfo{}, false
	}
	c.nativePTP = nativePTPAvailable
	c.nativeInfo = info
	return info, true
}

func (c *ProbeClient) hasNativePTP() bool {
	if c.DisableNativePTP {
		return false
	}
	if c.nativePTP == nativePTPUnknown {
		_, ok := c.ProbeNativePTP()
		return ok
	}
	return c.nativePTP == nativePTPAvailable
}

// NativePTPActive reports whether this client is using the zero-maint 0x94F0/0x94F1 path.
func (c *ProbeClient) NativePTPActive() bool {
	return c.nativePTP == nativePTPAvailable
}

func (c *ProbeClient) nativeReadMem(va uint64, length uint32) ([]byte, error) {
	if length == 0 {
		return nil, nil
	}
	out := make([]byte, 0, length)
	var off uint32
	for off < length {
		chunk := length - off
		if chunk > NKNMemMaxChunk {
			chunk = NKNMemMaxChunk
		}
		cur := va + uint64(off)
		res, err := c.sess.Exec(nknPTPInCmd(c.b, NKNPTPInReadMem, uint32(cur), uint32(cur>>32), chunk, 0))
		if err != nil {
			return nil, fmt.Errorf("0x94F0 READ_MEM(0x%010x, %dB) transport: %w", cur, chunk, err)
		}
		if !res.OK {
			return nil, fmt.Errorf("0x94F0 READ_MEM(0x%010x, %dB) rejected: %s", cur, chunk, res.String())
		}
		copied := uint32(len(res.Data))
		if len(res.Params) >= 1 && res.Params[0] < copied {
			copied = res.Params[0]
		}
		if len(res.Params) >= 4 && res.Params[1] != 0 {
			esr := uint64(res.Params[1])
			far := uint64(res.Params[2]) | (uint64(res.Params[3]) << 32)
			return nil, fmt.Errorf("0x94F0 READ_MEM(0x%010x) faulted after %dB: ESR=0x%08x (%s) FAR=0x%016x",
				cur, copied, esr, DescribeEL1ESR(esr), far)
		}
		if copied < chunk {
			return nil, fmt.Errorf("0x94F0 READ_MEM(0x%010x) short read: got %dB want %dB", cur, copied, chunk)
		}
		out = append(out, res.Data[:chunk]...)
		off += chunk
	}
	return out, nil
}

func (c *ProbeClient) nativeWriteMem(va uint64, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	const maxChunk = int(NKNMemDefaultChunk) // safe for both direct USB and macOS icusb helper argv
	for off := 0; off < len(data); off += maxChunk {
		end := off + maxChunk
		if end > len(data) {
			end = len(data)
		}
		cur := va + uint64(off)
		res, err := c.sess.Exec(nknPTPOutCmd(c.b, data[off:end], NKNPTPOutWriteMem, uint32(cur), uint32(cur>>32), 0))
		if err != nil {
			return fmt.Errorf("0x94F1 WRITE_MEM(0x%010x, %dB) transport: %w", cur, end-off, err)
		}
		if !res.OK {
			return fmt.Errorf("0x94F1 WRITE_MEM(0x%010x, %dB) rejected: %s", cur, end-off, res.String())
		}
		if len(res.Params) >= 3 && res.Params[1] != 0 {
			esr := uint64(res.Params[1])
			far := uint64(res.Params[2])
			if len(res.Params) >= 4 {
				far |= uint64(res.Params[3]) << 32
			}
			return fmt.Errorf("0x94F1 WRITE_MEM(0x%010x) faulted: ESR=0x%08x (%s) FAR=0x%016x",
				cur, esr, DescribeEL1ESR(esr), far)
		}
	}
	return nil
}

func canUseNativeDirectMboxExec(cmd, flags uint32, args [4]uint64, reqPayload []byte) bool {
	if flags != 0 || args[3] != 0 {
		return false
	}
	if args[0] > 0xFFFFFFFF || args[1] > 0xFFFFFFFF || args[2] > 0xFFFFFFFF {
		return false
	}
	switch cmd {
	case NKNPrbCmdLoadProbe, NKNPrbCmdUnloadProbe, NKNPrbCmdEnterACM, NKNPrbCmdExitACM:
		return false
	}
	return true
}

func (c *ProbeClient) nativeMboxExec(cmd uint32, args [4]uint64, reqPayload []byte) (ProbeMailboxHeader, []byte, error) {
	var raw []byte
	if len(reqPayload) == 0 {
		res, err := c.sess.Exec(nknPTPInCmd(c.b, NKNPTPInMboxExec, cmd, uint32(args[0]), uint32(args[1]), uint32(args[2])))
		if err != nil {
			return ProbeMailboxHeader{}, nil, fmt.Errorf("0x94F0 MBOX_EXEC(cmd=%d) transport: %w", cmd, err)
		}
		if !res.OK {
			return ProbeMailboxHeader{}, nil, fmt.Errorf("0x94F0 MBOX_EXEC(cmd=%d) rejected: %s", cmd, res.String())
		}
		raw = res.Data
	} else {
		wres, err := c.sess.Exec(nknPTPOutCmd(c.b, reqPayload, NKNPTPOutMboxExec, cmd, uint32(args[0]), uint32(args[1]), uint32(args[2])))
		if err != nil {
			return ProbeMailboxHeader{}, nil, fmt.Errorf("0x94F1 MBOX_EXEC(cmd=%d) transport: %w", cmd, err)
		}
		if !wres.OK {
			return ProbeMailboxHeader{}, nil, fmt.Errorf("0x94F1 MBOX_EXEC(cmd=%d) rejected: %s", cmd, wres.String())
		}
		rres, err := c.sess.Exec(nknPTPInCmd(c.b, NKNPTPInReadMboxPayload))
		if err != nil {
			return ProbeMailboxHeader{}, nil, fmt.Errorf("0x94F0 READ_MBOX_PAYLOAD(cmd=%d) transport: %w", cmd, err)
		}
		if !rres.OK {
			return ProbeMailboxHeader{}, nil, fmt.Errorf("0x94F0 READ_MBOX_PAYLOAD(cmd=%d) rejected: %s", cmd, rres.String())
		}
		raw = rres.Data
	}

	if len(raw) < int(NKNProbeMboxHdrSize) {
		return ProbeMailboxHeader{}, nil, fmt.Errorf("0x94F0 MBOX_EXEC(cmd=%d) short reply %dB < %dB", cmd, len(raw), NKNProbeMboxHdrSize)
	}
	hdr, err := DecodeProbeMailboxHeader(raw[:NKNProbeMboxHdrSize])
	if err != nil {
		return ProbeMailboxHeader{}, nil, err
	}
	var respPayload []byte
	if hdr.RespLen > 0 {
		want := int(hdr.RespLen)
		if want > int(NKNProbePayloadMax) {
			want = int(NKNProbePayloadMax)
		}
		avail := len(raw) - int(NKNProbeMboxHdrSize)
		if want > avail {
			want = avail
		}
		if want > 0 {
			respPayload = append([]byte(nil), raw[NKNProbeMboxHdrSize:int(NKNProbeMboxHdrSize)+want]...)
		}
	}
	if hdr.Status != NKNPrbOK {
		return hdr, respPayload, &ProbeStatusError{
			Cmd:         cmd,
			Status:      hdr.Status,
			FaultESR:    hdr.FaultESR,
			FaultFAR:    hdr.FaultFAR,
			FaultELR:    hdr.FaultELR,
			LastLoadErr: hdr.LastLoadErr,
		}
	}
	return hdr, respPayload, nil
}

func (c *ProbeClient) nativeReadNKDL(off, length uint32) ([]byte, error) {
	res, err := c.sess.Exec(nknPTPInCmd(c.b, NKNPTPInReadNKDL, off, length))
	if err != nil {
		return nil, fmt.Errorf("0x94F0 READ_NKDL transport: %w", err)
	}
	if !res.OK {
		return nil, fmt.Errorf("0x94F0 READ_NKDL rejected: %s", res.String())
	}
	return res.Data, nil
}

func (c *ProbeClient) nativeReadJobOut(off, length uint32) ([]byte, error) {
	res, err := c.sess.Exec(nknPTPInCmd(c.b, NKNPTPInReadJobOut, off, length))
	if err != nil {
		return nil, fmt.Errorf("0x94F0 READ_JOB_OUT transport: %w", err)
	}
	if !res.OK {
		return nil, fmt.Errorf("0x94F0 READ_JOB_OUT rejected: %s", res.String())
	}
	return res.Data, nil
}

func (c *ProbeClient) nativeReadRing(off, length uint32) ([]byte, error) {
	res, err := c.sess.Exec(nknPTPInCmd(c.b, NKNPTPInReadRing, off, length))
	if err != nil {
		return nil, fmt.Errorf("0x94F0 READ_RING transport: %w", err)
	}
	if !res.OK {
		return nil, fmt.Errorf("0x94F0 READ_RING rejected: %s", res.String())
	}
	return res.Data, nil
}

func (c *ProbeClient) nativeWriteJobIn(pkt []byte, autoStart bool) error {
	var startFlag uint32
	if autoStart {
		startFlag = 1
	}
	res, err := c.sess.Exec(nknPTPOutCmd(c.b, pkt, NKNPTPOutWriteJobIn, startFlag))
	if err != nil {
		return fmt.Errorf("0x94F1 WRITE_JOB_IN transport: %w", err)
	}
	if !res.OK {
		return fmt.Errorf("0x94F1 WRITE_JOB_IN rejected: %s", res.String())
	}
	if autoStart && len(res.Params) >= 2 && int32(res.Params[1]) != NKNPrbOK {
		return &ProbeStatusError{Cmd: NKNPrbCmdJobStart, Status: int32(res.Params[1])}
	}
	return nil
}
