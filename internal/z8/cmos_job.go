// SPDX-License-Identifier: Apache-2.0
// Clean-room host codecs, built-in presets, and autonomous batch job runner
// for Nikon Z 8 (v3.12) NKNPROBE.BIN "NKNJ" v1 -> "NKNR" v1 task packets.
//
// Zero camera firmware bytes are included. All struct sizes, offsets, flags,
// and opcodes match firmware/nknmod/nknprobe_abi.h byte-for-byte.
package z8

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Frozen NKNJ/NKNR v1 Cave #1 tail addresses and limits (firmware/nknmod/nknprobe_abi.h).
const (
	NKNProbeJobInVA      uint64 = 0x0000000E101A0000
	NKNProbeJobInPA      uint64 = 0x0000000A101A0000
	NKNProbeJobInSize    uint32 = 0x00010000 // 64 KiB
	NKNProbeJobOutVA     uint64 = 0x0000000E101B0000
	NKNProbeJobOutPA     uint64 = 0x0000000A101B0000
	NKNProbeJobOutSize   uint32 = 0x00030000 // 192 KiB
	NKNProbeJobStateVA   uint64 = 0x0000000E101E0000
	NKNJMagic            uint32 = 0x4A4E4B4E // "NKNJ" LE
	NKNRMagic            uint32 = 0x524E4B4E // "NKNR" LE
	NKNJVersion          uint16 = 1
	NKNJHdrSize          uint32 = 64
	NKNJStepSize         uint32 = 32
	NKNRHdrSize          uint32 = 64
	NKNRRecSize          uint32 = 16
	NKNJMaxSteps         uint32 = (NKNProbeJobInSize - NKNJHdrSize) / NKNJStepSize
	NKNJDefaultTimeoutMs uint32 = 30000
	NKNJMaxTimeoutMs     uint32 = 120000
)

// Header flags in nknj_hdr_t.flags.
const (
	NKNJFlagAbortOnStepFail uint32 = 1 << 0
	NKNJFlagAutorun         uint32 = 1 << 1
)

// Step flags in nknj_step_t.flags.
const (
	NKNJStepAbortOnErr     uint16 = 1 << 0
	NKNJStepContinueOnFail uint16 = 1 << 1
	NKNJStepVDSync         uint16 = 1 << 2
	NKNJStepNoReadOrig     uint16 = 1 << 3
	NKNJStepNoRestore      uint16 = 1 << 4
)

// Step opcodes matching enum nknj_op.
const (
	JobOpNOP            uint16 = 0
	JobOpWaitMs         uint16 = 1
	JobOpWaitVD         uint16 = 2
	JobOpSpi8Read       uint16 = 3
	JobOpSpi8Dump       uint16 = 4
	JobOpSpi8Write      uint16 = 5
	JobOpSpi8Restore    uint16 = 6
	JobOpSpi8SniffCtl   uint16 = 7
	JobOpMMIORead32     uint16 = 8
	JobOpMMIOWrite32    uint16 = 9
	JobOpMMIOScan       uint16 = 10
	JobOpDGOState       uint16 = 11
	JobOpTimingMeasure  uint16 = 12
	JobOpTimingApplyTTL uint16 = 13
	JobOpSnapshotCMOS   uint16 = 14
	JobOpChkSLVSECErr   uint16 = 15
	JobOpDrainSpi8Ring  uint16 = 16
	JobOpMemRead        uint16 = 17
	JobOpMemWrite       uint16 = 18
	JobOpAuditPatches   uint16 = 19
	JobOpHealth         uint16 = 20
	JobOpCount          uint16 = 21

	NKNJOpMemRead      uint16 = JobOpMemRead
	NKNJOpMemWrite     uint16 = JobOpMemWrite
	NKNJOpAuditPatches uint16 = JobOpAuditPatches
	NKNJOpHealth       uint16 = JobOpHealth
)

// Job result states matching enum nknr_state.
const (
	NKNRStateIdle    uint32 = 0
	NKNRStateRunning uint32 = 2
	NKNRStateDone    uint32 = 3
	NKNRStateFailed  uint32 = 4
	NKNRStateAborted uint32 = 5
)

// JobOpName returns the canonical lowercase opcode name for an nknj_op.
func JobOpName(op uint16) string {
	switch op {
	case JobOpNOP:
		return "nop"
	case JobOpWaitMs:
		return "wait_ms"
	case JobOpWaitVD:
		return "wait_vd"
	case JobOpSpi8Read:
		return "spi8_read"
	case JobOpSpi8Dump:
		return "spi8_dump"
	case JobOpSpi8Write:
		return "spi8_write"
	case JobOpSpi8Restore:
		return "spi8_restore"
	case JobOpSpi8SniffCtl:
		return "spi8_sniff_ctl"
	case JobOpMMIORead32:
		return "mmio_read32"
	case JobOpMMIOWrite32:
		return "mmio_write32"
	case JobOpMMIOScan:
		return "mmio_scan"
	case JobOpDGOState:
		return "dgo_state"
	case JobOpTimingMeasure:
		return "timing_measure"
	case JobOpTimingApplyTTL:
		return "timing_apply_ttl"
	case JobOpSnapshotCMOS:
		return "snapshot_cmos"
	case JobOpChkSLVSECErr:
		return "chk_slvsec_err"
	case JobOpDrainSpi8Ring:
		return "drain_spi8_ring"
	case JobOpMemRead:
		return "mem_read"
	case JobOpMemWrite:
		return "mem_write"
	case JobOpAuditPatches:
		return "audit_patches"
	case JobOpHealth:
		return "health"
	default:
		return fmt.Sprintf("op_%d", op)
	}
}

// ParseJobOp parses a symbolic opcode name (or numeric id 0..20).
func ParseJobOp(s string) (uint16, error) {
	norm := strings.ToLower(strings.TrimSpace(s))
	norm = strings.ReplaceAll(norm, "-", "_")
	norm = strings.TrimPrefix(norm, "job_op_")
	switch norm {
	case "nop":
		return JobOpNOP, nil
	case "wait_ms":
		return JobOpWaitMs, nil
	case "wait_vd":
		return JobOpWaitVD, nil
	case "spi8_read":
		return JobOpSpi8Read, nil
	case "spi8_dump", "spi8_dump_range":
		return JobOpSpi8Dump, nil
	case "spi8_write":
		return JobOpSpi8Write, nil
	case "spi8_restore":
		return JobOpSpi8Restore, nil
	case "spi8_sniff_ctl":
		return JobOpSpi8SniffCtl, nil
	case "mmio_read32", "mmio_read":
		return JobOpMMIORead32, nil
	case "mmio_write32", "mmio_write":
		return JobOpMMIOWrite32, nil
	case "mmio_scan":
		return JobOpMMIOScan, nil
	case "dgo_state", "dgo_probe":
		return JobOpDGOState, nil
	case "timing_measure", "timing_audit":
		return JobOpTimingMeasure, nil
	case "timing_apply_ttl", "timing_apply":
		return JobOpTimingApplyTTL, nil
	case "snapshot_cmos", "snapshot":
		return JobOpSnapshotCMOS, nil
	case "chk_slvsec_err", "chk_slvsec":
		return JobOpChkSLVSECErr, nil
	case "drain_spi8_ring", "drain_ring":
		return JobOpDrainSpi8Ring, nil
	case "mem_read":
		return JobOpMemRead, nil
	case "mem_write":
		return JobOpMemWrite, nil
	case "audit_patches", "audit":
		return JobOpAuditPatches, nil
	case "health":
		return JobOpHealth, nil
	}
	v, err := strconv.ParseUint(norm, 0, 16)
	if err == nil && v < uint64(JobOpCount) {
		return uint16(v), nil
	}
	return 0, fmt.Errorf("unknown NKNJ step op %q", s)
}

// NKNRStateName returns a readable label for nknr_hdr_t.state.
func NKNRStateName(st uint32) string {
	switch st {
	case NKNRStateIdle:
		return "IDLE"
	case NKNRStateRunning:
		return "RUNNING"
	case NKNRStateDone:
		return "DONE"
	case NKNRStateFailed:
		return "FAILED"
	case NKNRStateAborted:
		return "ABORTED"
	default:
		return fmt.Sprintf("STATE(%d)", st)
	}
}

// IsJobTerminalState reports whether an NKNR job has finished running.
func IsJobTerminalState(st uint32) bool {
	return st == NKNRStateDone || st == NKNRStateFailed || st == NKNRStateAborted
}

// JobStepSpec is a JSON-friendly description of one NKNJ step.
type JobStepSpec struct {
	Op             string              `json:"op"`
	Flags          uint16              `json:"flags,omitempty"`
	AbortOnErr     bool                `json:"abort_on_err,omitempty"`
	ContinueOnFail bool                `json:"continue_on_fail,omitempty"`
	VDSync         bool                `json:"vd_sync,omitempty"`
	NoReadOrig     bool                `json:"no_read_orig,omitempty"`
	NoRestore      bool                `json:"no_restore,omitempty"`
	TimeoutMs      uint32              `json:"timeout_ms,omitempty"`
	A0             uint64              `json:"a0,omitempty"`
	A1             uint64              `json:"a1,omitempty"`
	A2             uint64              `json:"a2,omitempty"`
	MemWriteHex    string              `json:"mem_write_hex,omitempty"`
	TimingApply    *TimingApplyRequest `json:"timing_apply,omitempty"`
	Label          string              `json:"label,omitempty"`
}

// JobSpec is a JSON-friendly specification of an autonomous NKNJ v1 batch packet.
type JobSpec struct {
	JobID     uint32        `json:"job_id,omitempty"`
	Flags     uint32        `json:"flags,omitempty"`
	Autorun   bool          `json:"autorun,omitempty"`
	TimeoutMs uint32        `json:"timeout_ms,omitempty"`
	Steps     []JobStepSpec `json:"steps"`
}

// JobSpecHasMutatingOps reports whether any step modifies IMX609 SPI8 or SC2007 MMIO state.
func JobSpecHasMutatingOps(spec JobSpec) bool {
	for _, s := range spec.Steps {
		op, err := ParseJobOp(s.Op)
		if err != nil {
			continue
		}
		switch op {
		case JobOpSpi8Write, JobOpMMIOWrite32, JobOpTimingApplyTTL, JobOpMemWrite:
			return true
		}
	}
	return false
}

// LoadJobSpecFile reads a JSON JobSpec from disk.
func LoadJobSpecFile(path string) (JobSpec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return JobSpec{}, fmt.Errorf("read job spec %s: %w", path, err)
	}
	var spec JobSpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		return JobSpec{}, fmt.Errorf("parse job spec JSON %s: %w", path, err)
	}
	if len(spec.Steps) == 0 {
		return JobSpec{}, fmt.Errorf("job spec %s has 0 steps", path)
	}
	return spec, nil
}

// EncodeJobPacket validates and encodes a JobSpec into a CRC-32 sealed "NKNJ" v1 packet.
func EncodeJobPacket(spec JobSpec) ([]byte, error) {
	if len(spec.Steps) == 0 {
		return nil, fmt.Errorf("NKNJ packet requires at least 1 step")
	}
	if uint32(len(spec.Steps)) > NKNJMaxSteps {
		return nil, fmt.Errorf("NKNJ step count %d exceeds max %d", len(spec.Steps), NKNJMaxSteps)
	}
	if spec.TimeoutMs > NKNJMaxTimeoutMs {
		return nil, fmt.Errorf("NKNJ timeout_ms %d exceeds max %d", spec.TimeoutMs, NKNJMaxTimeoutMs)
	}

	hdrFlags := spec.Flags
	if hdrFlags&NKNJFlagAbortOnStepFail == 0 {
		hdrFlags |= NKNJFlagAbortOnStepFail
	}
	if spec.Autorun {
		hdrFlags |= NKNJFlagAutorun
	}

	stepCount := uint32(len(spec.Steps))
	inlineBase := NKNJHdrSize + stepCount*NKNJStepSize
	var inlineBuf []byte

	type wireStep struct {
		op        uint16
		flags     uint16
		timeoutMs uint32
		a0, a1, a2 uint64
	}
	steps := make([]wireStep, len(spec.Steps))

	for i, st := range spec.Steps {
		op, err := ParseJobOp(st.Op)
		if err != nil {
			return nil, fmt.Errorf("step[%d]: %w", i, err)
		}
		sf := st.Flags
		if st.AbortOnErr {
			sf |= NKNJStepAbortOnErr
		}
		if st.ContinueOnFail {
			sf |= NKNJStepContinueOnFail
		}
		if st.VDSync {
			sf |= NKNJStepVDSync
		}
		if st.NoReadOrig {
			sf |= NKNJStepNoReadOrig
		}
		if st.NoRestore {
			sf |= NKNJStepNoRestore
		}
		a0, a1, a2 := st.A0, st.A1, st.A2

		switch op {
		case JobOpSpi8Write:
			if bad, why := IsDoNotTouchIMX609Reg(uint16(a0)); bad {
				return nil, fmt.Errorf("step[%d] refusing DO-NOT-TOUCH IMX609 reg 0x%04x: %s", i, uint16(a0), why)
			}
		case JobOpMemWrite:
			if strings.TrimSpace(st.MemWriteHex) != "" {
				rawBytes, herr := hex.DecodeString(strings.NewReplacer(" ", "", "0x", "", "0X", "").Replace(strings.TrimSpace(st.MemWriteHex)))
				if herr != nil || len(rawBytes) == 0 {
					return nil, fmt.Errorf("step[%d] invalid mem_write_hex: %v", i, herr)
				}
				for len(inlineBuf)%8 != 0 {
					inlineBuf = append(inlineBuf, 0)
				}
				inlineOff := uint64(inlineBase) + uint64(len(inlineBuf))
				a1 = inlineOff | (uint64(len(rawBytes)) << 32)
				inlineBuf = append(inlineBuf, rawBytes...)
			}
		case JobOpTimingApplyTTL:
			if st.TimingApply != nil {
				wireReq, err := EncodeTimingApplyRequest(*st.TimingApply)
				if err != nil {
					return nil, fmt.Errorf("step[%d] timing_apply: %w", i, err)
				}
				// Ensure 8-byte alignment inside the NKNJ packet.
				for len(inlineBuf)%8 != 0 {
					inlineBuf = append(inlineBuf, 0)
				}
				a0 = uint64(inlineBase) + uint64(len(inlineBuf))
				inlineBuf = append(inlineBuf, wireReq...)
			} else if a0 < uint64(inlineBase) || a0%8 != 0 {
				return nil, fmt.Errorf("step[%d] timing_apply_ttl requires timing_apply struct or 8B-aligned inline offset >= %d", i, inlineBase)
			}
		}

		steps[i] = wireStep{
			op:        op,
			flags:     sf,
			timeoutMs: st.TimeoutMs,
			a0:        a0,
			a1:        a1,
			a2:        a2,
		}
	}

	totalLen := inlineBase + uint32(len(inlineBuf))
	if totalLen > NKNProbeJobInSize {
		return nil, fmt.Errorf("NKNJ packet size %dB exceeds JOB_IN capacity %dB", totalLen, NKNProbeJobInSize)
	}

	buf := make([]byte, totalLen)
	le := binary.LittleEndian
	for i, s := range steps {
		off := int(NKNJHdrSize) + i*int(NKNJStepSize)
		le.PutUint16(buf[off+0x00:], s.op)
		le.PutUint16(buf[off+0x02:], s.flags)
		le.PutUint32(buf[off+0x04:], s.timeoutMs)
		le.PutUint64(buf[off+0x08:], s.a0)
		le.PutUint64(buf[off+0x10:], s.a1)
		le.PutUint64(buf[off+0x18:], s.a2)
	}
	copy(buf[inlineBase:], inlineBuf)

	crc := crc32.ChecksumIEEE(buf[NKNJHdrSize:totalLen])
	le.PutUint32(buf[0x00:], NKNJMagic)
	le.PutUint16(buf[0x04:], NKNJVersion)
	le.PutUint16(buf[0x06:], uint16(NKNJHdrSize))
	le.PutUint32(buf[0x08:], totalLen)
	le.PutUint32(buf[0x0C:], crc)
	le.PutUint32(buf[0x10:], spec.JobID)
	le.PutUint32(buf[0x14:], stepCount)
	le.PutUint32(buf[0x18:], hdrFlags)
	le.PutUint32(buf[0x1C:], spec.TimeoutMs)
	return buf, nil
}

// NKNRHeader matches nknr_hdr_t (64 bytes LE) byte-for-byte.
type NKNRHeader struct {
	Magic      uint32 `json:"magic"`
	Version    uint16 `json:"version"`
	HdrSize    uint16 `json:"hdr_size"`
	TotalLen   uint32 `json:"total_len"`
	CRC32      uint32 `json:"crc32"`
	CRC32Hex   string `json:"crc32_hex"`
	JobID      uint32 `json:"job_id"`
	State      uint32 `json:"state"`
	StateName  string `json:"state_name"`
	Status     int32  `json:"status"`
	StatusName string `json:"status_name"`
	StepsDone  uint32 `json:"steps_done"`
	StepCount  uint32 `json:"step_count"`
	FailStep   uint32 `json:"fail_step"`
	ElapsedMs  uint32 `json:"elapsed_ms"`
	Restored   uint32 `json:"restored"`
	SLVSECMask uint32 `json:"slvsec_mask"`
	FromCard   bool   `json:"from_card"`
}

// EncodeNKNRHeader serializes an NKNRHeader to 64 bytes LE (for tests/tooling).
func EncodeNKNRHeader(h NKNRHeader) []byte {
	buf := make([]byte, NKNRHdrSize)
	le := binary.LittleEndian
	magic := h.Magic
	if magic == 0 {
		magic = NKNRMagic
	}
	ver := h.Version
	if ver == 0 {
		ver = NKNJVersion
	}
	hsz := h.HdrSize
	if hsz == 0 {
		hsz = uint16(NKNRHdrSize)
	}
	le.PutUint32(buf[0x00:], magic)
	le.PutUint16(buf[0x04:], ver)
	le.PutUint16(buf[0x06:], hsz)
	le.PutUint32(buf[0x08:], h.TotalLen)
	le.PutUint32(buf[0x0C:], h.CRC32)
	le.PutUint32(buf[0x10:], h.JobID)
	le.PutUint32(buf[0x14:], h.State)
	le.PutUint32(buf[0x18:], uint32(h.Status))
	le.PutUint32(buf[0x1C:], h.StepsDone)
	le.PutUint32(buf[0x20:], h.StepCount)
	le.PutUint32(buf[0x24:], h.FailStep)
	le.PutUint32(buf[0x28:], h.ElapsedMs)
	le.PutUint32(buf[0x2C:], h.Restored)
	le.PutUint32(buf[0x30:], h.SLVSECMask)
	if h.FromCard {
		le.PutUint32(buf[0x34:], 1)
	}
	return buf
}

// DecodeNKNRHeader parses a 64-byte nknr_hdr_t.
func DecodeNKNRHeader(raw []byte) (NKNRHeader, error) {
	if len(raw) < int(NKNRHdrSize) {
		return NKNRHeader{}, fmt.Errorf("NKNR header too short: %dB < %dB", len(raw), NKNRHdrSize)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x00:0x04])
	if magic != NKNRMagic {
		return NKNRHeader{}, fmt.Errorf("NKNR bad magic 0x%08x (want 0x%08x \"NKNR\")", magic, NKNRMagic)
	}
	ver := le.Uint16(raw[0x04:0x06])
	hsz := le.Uint16(raw[0x06:0x08])
	if ver != NKNJVersion || hsz < uint16(NKNRHdrSize) {
		return NKNRHeader{}, fmt.Errorf("NKNR unsupported version=%d hdr_size=%d", ver, hsz)
	}
	crcVal := le.Uint32(raw[0x0C:0x10])
	st := le.Uint32(raw[0x14:0x18])
	status := int32(le.Uint32(raw[0x18:0x1C]))
	return NKNRHeader{
		Magic:      magic,
		Version:    ver,
		HdrSize:    hsz,
		TotalLen:   le.Uint32(raw[0x08:0x0C]),
		CRC32:      crcVal,
		CRC32Hex:   fmt.Sprintf("0x%08x", crcVal),
		JobID:      le.Uint32(raw[0x10:0x14]),
		State:      st,
		StateName:  NKNRStateName(st),
		Status:     status,
		StatusName: ProbeStatusName(status),
		StepsDone:  le.Uint32(raw[0x1C:0x20]),
		StepCount:  le.Uint32(raw[0x20:0x24]),
		FailStep:   le.Uint32(raw[0x24:0x28]),
		ElapsedMs:  le.Uint32(raw[0x28:0x2C]),
		Restored:   le.Uint32(raw[0x2C:0x30]),
		SLVSECMask: le.Uint32(raw[0x30:0x34]),
		FromCard:   le.Uint32(raw[0x34:0x38]) != 0,
	}, nil
}

// JobSpi8WriteData decodes the 4-byte record emitted by JOB_OP_SPI8_WRITE.
type JobSpi8WriteData struct {
	PrevVal    uint8 `json:"prev_val"`
	AppliedVal uint8 `json:"applied_val"`
	SlotIdx    uint8 `json:"slot_idx"`
}

// JobSLVSECData decodes the 36-byte record emitted by JOB_OP_CHK_SLVSEC_ERR.
type JobSLVSECData struct {
	NewErrMask uint32    `json:"new_err_mask"`
	Current    [8]uint32 `json:"current_regs"`
}

// JobResultRecord holds one decoded nknr_rec_t entry plus typed payload fields.
type JobResultRecord struct {
	StepIdx     uint16               `json:"step_idx"`
	Op          uint16               `json:"op"`
	OpName      string               `json:"op_name"`
	RC          int32                `json:"rc"`
	RCName      string               `json:"rc_name"`
	DataLen     uint32               `json:"data_len"`
	TimeMs      uint32               `json:"t_ms"`
	RawHex      string               `json:"raw_hex,omitempty"`
	Spi8Write   *JobSpi8WriteData    `json:"spi8_write,omitempty"`
	Uint32Val   *uint32              `json:"u32_val,omitempty"`
	MMIOValues  []uint32             `json:"mmio_values,omitempty"`
	MMIOScan    []MMIOScanEntry      `json:"mmio_scan,omitempty"`
	DGOState    *DGOStateReport      `json:"dgo_state,omitempty"`
	Timing      *TimingReport        `json:"timing,omitempty"`
	TimingAudit *TimingAuditReport   `json:"timing_audit,omitempty"`
	TimingApply *TimingApplyResponse `json:"timing_apply,omitempty"`
	Snapshot    *CMOSSnapshot        `json:"snapshot,omitempty"`
	SLVSEC      *JobSLVSECData       `json:"slvsec,omitempty"`
	Spi8Records []Spi8RingRecord     `json:"spi8_records,omitempty"`
	PatchAudit  *PatchAuditReport    `json:"patch_audit,omitempty"`
	Health      *HealthReport        `json:"health,omitempty"`
	DecodeErr   string               `json:"decode_err,omitempty"`
}

// JobResultReport holds a complete decoded "NKNR" v1 result packet.
type JobResultReport struct {
	CapturedAt string            `json:"captured_at"`
	Source     string            `json:"source,omitempty"`
	Header     NKNRHeader        `json:"header"`
	CRCValid   bool              `json:"crc_valid"`
	Records    []JobResultRecord `json:"records"`
	RawBytes   []byte            `json:"-"`
}

// DecodeJobResult parses and validates a complete "NKNR" v1 result packet.
func DecodeJobResult(raw []byte) (*JobResultReport, error) {
	hdr, err := DecodeNKNRHeader(raw)
	if err != nil {
		return nil, err
	}
	if hdr.TotalLen < uint32(hdr.HdrSize) || hdr.TotalLen > uint32(len(raw)) {
		return nil, fmt.Errorf("NKNR total_len=%d out of bounds for buffer len=%d", hdr.TotalLen, len(raw))
	}

	crcValid := true
	if IsJobTerminalState(hdr.State) {
		gotCRC := crc32.ChecksumIEEE(raw[hdr.HdrSize:hdr.TotalLen])
		if gotCRC != hdr.CRC32 {
			return nil, fmt.Errorf("NKNR CRC-32 mismatch: got 0x%08x want 0x%08x", gotCRC, hdr.CRC32)
		}
	}

	le := binary.LittleEndian
	rep := &JobResultReport{
		CapturedAt: time.Now().UTC().Format(time.RFC3339),
		Header:     hdr,
		CRCValid:   crcValid,
		Records:    []JobResultRecord{},
		RawBytes:   append([]byte(nil), raw[:hdr.TotalLen]...),
	}

	pos := uint32(hdr.HdrSize)
	for pos+NKNRRecSize <= hdr.TotalLen {
		stepIdx := le.Uint16(raw[pos+0x00 : pos+0x02])
		op := le.Uint16(raw[pos+0x02 : pos+0x04])
		rc := int32(le.Uint32(raw[pos+0x04 : pos+0x08]))
		dlen := le.Uint32(raw[pos+0x08 : pos+0x0C])
		tms := le.Uint32(raw[pos+0x0C : pos+0x10])
		dataStart := pos + NKNRRecSize
		if dataStart+dlen > hdr.TotalLen {
			return nil, fmt.Errorf("NKNR record for step %d truncated: need %dB, have %dB",
				stepIdx, dlen, hdr.TotalLen-dataStart)
		}
		data := raw[dataStart : dataStart+dlen]
		rec := JobResultRecord{
			StepIdx: stepIdx,
			Op:      op,
			OpName:  JobOpName(op),
			RC:      rc,
			RCName:  ProbeStatusName(rc),
			DataLen: dlen,
			TimeMs:  tms,
		}

		if dlen > 0 {
			switch op {
			case JobOpSpi8Read, JobOpSpi8Dump:
				rec.RawHex = hex.EncodeToString(data)
			case JobOpSpi8Write:
				if len(data) >= 3 {
					rec.Spi8Write = &JobSpi8WriteData{
						PrevVal:    data[0],
						AppliedVal: data[1],
						SlotIdx:    data[2],
					}
				}
			case JobOpSpi8Restore, JobOpMMIOWrite32:
				if len(data) >= 4 {
					v := le.Uint32(data[0:4])
					rec.Uint32Val = &v
				}
			case JobOpMMIORead32:
				n := len(data) / 4
				rec.MMIOValues = make([]uint32, n)
				for i := 0; i < n; i++ {
					rec.MMIOValues[i] = le.Uint32(data[i*4 : i*4+4])
				}
			case JobOpMMIOScan:
				n := len(data) / 8
				rec.MMIOScan = make([]MMIOScanEntry, n)
				for i := 0; i < n; i++ {
					val := le.Uint32(data[i*8 : i*8+4])
					esr := le.Uint32(data[i*8+4 : i*8+8])
					ent := MMIOScanEntry{
						Val:     val,
						ValHex:  fmt.Sprintf("0x%08x", val),
						ESR:     esr,
						Faulted: esr != 0,
					}
					if esr != 0 {
						ent.ESRDesc = DescribeEL1ESR(uint64(esr))
					}
					rec.MMIOScan[i] = ent
				}
			case JobOpDGOState:
				if st, derr := DecodeDGOStateReport(data); derr == nil {
					rec.DGOState = st
				} else {
					rec.DecodeErr = derr.Error()
					rec.RawHex = hex.EncodeToString(data)
				}
			case JobOpTimingMeasure:
				if tr, derr := DecodeTimingReport(data); derr == nil {
					rec.Timing = tr
					rec.TimingAudit = BuildTimingAuditReport(tr)
				} else {
					rec.DecodeErr = derr.Error()
					rec.RawHex = hex.EncodeToString(data)
				}
			case JobOpTimingApplyTTL:
				if tr, derr := DecodeTimingApplyResponse(data); derr == nil {
					rec.TimingApply = tr
				} else {
					rec.DecodeErr = derr.Error()
					rec.RawHex = hex.EncodeToString(data)
				}
			case JobOpSnapshotCMOS:
				if sn, derr := DecodeCMOSSnapshot(data); derr == nil {
					rec.Snapshot = sn
				} else {
					rec.DecodeErr = derr.Error()
					rec.RawHex = hex.EncodeToString(data)
				}
			case JobOpChkSLVSECErr:
				if len(data) >= 36 {
					sd := &JobSLVSECData{NewErrMask: le.Uint32(data[0:4])}
					for i := 0; i < 8; i++ {
						sd.Current[i] = le.Uint32(data[4+i*4 : 8+i*4])
					}
					rec.SLVSEC = sd
				} else {
					rec.RawHex = hex.EncodeToString(data)
				}
			case JobOpDrainSpi8Ring:
				n := len(data) / int(NKNProbeSpi8RecSize)
				rec.Spi8Records = make([]Spi8RingRecord, 0, n)
				for i := 0; i < n; i++ {
					if r, derr := DecodeSpi8RingRecord(data[i*16 : (i+1)*16]); derr == nil {
						rec.Spi8Records = append(rec.Spi8Records, r)
					}
				}
			case JobOpMemRead:
				rec.RawHex = hex.EncodeToString(data)
			case JobOpMemWrite:
				if len(data) >= 4 {
					v := le.Uint32(data[0:4])
					rec.Uint32Val = &v
				}
				rec.RawHex = hex.EncodeToString(data)
			case JobOpAuditPatches:
				if pa, derr := DecodePatchAuditReport(data); derr == nil {
					rec.PatchAudit = pa
				} else {
					rec.DecodeErr = derr.Error()
					rec.RawHex = hex.EncodeToString(data)
				}
			case JobOpHealth:
				if hr, derr := DecodeHealthReport(data); derr == nil {
					rec.Health = hr
				} else {
					rec.DecodeErr = derr.Error()
					rec.RawHex = hex.EncodeToString(data)
				}
			default:
				rec.RawHex = hex.EncodeToString(data)
			}
		}

		rep.Records = append(rep.Records, rec)
		padded := (dlen + 7) &^ 7
		pos = dataStart + padded
	}

	return rep, nil
}

// BuildJobPreset returns one of the curated read-only autonomous hardware probe presets.
func BuildJobPreset(name string) (JobSpec, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "page0-dgo-audit":
		return JobSpec{
			JobID:     0x5044474F, // "PDGO"
			TimeoutMs: 10000,
			Steps: []JobStepSpec{
				{Op: "chk_slvsec_err", Label: "slvsec_baseline"},
				{Op: "dgo_state", Label: "dgo_state"},
				{Op: "spi8_dump", A0: 0x0000, A1: 0x0200, Label: "spi8_page0_1"},
				{Op: "wait_vd", A0: 2, Label: "wait_2vd"},
				{Op: "chk_slvsec_err", AbortOnErr: true, Label: "slvsec_verify"},
			},
		}, nil
	case "timing-sweep":
		return JobSpec{
			JobID:     0x54494D45, // "TIME"
			TimeoutMs: 15000,
			Steps: []JobStepSpec{
				{Op: "chk_slvsec_err", Label: "slvsec_baseline"},
				{Op: "timing_measure", A0: 12, A1: 1500, Label: "timing_pass1"},
				{Op: "wait_vd", A0: 4, Label: "wait_4vd"},
				{Op: "timing_measure", A0: 12, A1: 1500, Label: "timing_pass2"},
				{Op: "dgo_state", Label: "dgo_state"},
				{Op: "chk_slvsec_err", AbortOnErr: true, Label: "slvsec_verify"},
			},
		}, nil
	case "full-hw-probe":
		return JobSpec{
			JobID:     0x46554C4C, // "FULL"
			TimeoutMs: 20000,
			Steps: []JobStepSpec{
				{Op: "chk_slvsec_err", Label: "slvsec_baseline"},
				{Op: "snapshot_cmos", Label: "snapshot_cmos"},
				{Op: "dgo_state", Label: "dgo_state"},
				{Op: "spi8_dump", A0: 0x0000, A1: 0x0200, Label: "spi8_page0_1"},
				{Op: "timing_measure", A0: 12, A1: 1500, Label: "timing_audit"},
				{Op: "mmio_scan", A0: 0x15083000, A1: 0x100, A2: 4, Label: "tg_scan"},
				{Op: "mmio_scan", A0: 0x15085000, A1: 0x160, A2: 4, Label: "slvsec_l0_scan"},
				{Op: "mmio_scan", A0: 0x15485400, A1: 0x100, A2: 4, Label: "disp1_zorder_csc_scan"},
				{Op: "chk_slvsec_err", AbortOnErr: true, Label: "slvsec_verify"},
				{Op: "drain_spi8_ring", A0: 64, Label: "ring_tail"},
			},
		}, nil
	case "ro-highpage":
		return BuildHighPageProbeJobSpec(HighPagePresetRO, 0)
	default:
		return JobSpec{}, fmt.Errorf("unknown job preset %q (want page0-dgo-audit|timing-sweep|full-hw-probe|ro-highpage)", name)
	}
}

// BuildPresetJobSpec is an alias for BuildJobPreset.
func BuildPresetJobSpec(name string) (JobSpec, error) {
	return BuildJobPreset(name)
}

// ---------------- Live ProbeClient NKNJ/NKNR Operations ----------------

// UploadJobPacket writes an encoded NKNJ packet to JOB_IN (0x0e_101A_0000) via
// zero-maint 0x94F1 WRITE_JOB_IN when native PTP is active, or <=16 KiB 0xF033
// slices with brief 0xF001..0xF002 windows otherwise.
func (c *ProbeClient) UploadJobPacket(pkt []byte) error {
	if len(pkt) < int(NKNJHdrSize) || uint32(len(pkt)) > NKNProbeJobInSize {
		return fmt.Errorf("NKNJ packet length %dB out of range [%d..%d]", len(pkt), NKNJHdrSize, NKNProbeJobInSize)
	}
	if c.hasNativePTP() {
		return c.nativeWriteJobIn(pkt, false)
	}
	const sliceMax = 16384
	for off := 0; off < len(pkt); off += sliceMax {
		end := off + sliceMax
		if end > len(pkt) {
			end = len(pkt)
		}
		if err := c.withMaint(func() error {
			return WriteRAM(c.sess, c.b, NKNProbeJobInVA+uint64(off), pkt[off:end], false)
		}); err != nil {
			return fmt.Errorf("upload NKNJ @ +0x%x: %w", off, err)
		}
	}
	return nil
}

// JobStart triggers CMD_JOB_START (18). When fromCard is true, NKNPROBE loads A:\NKNJOB.BIN.
func (c *ProbeClient) JobStart(fromCard bool) (ProbeMailboxHeader, error) {
	var arg0 uint64
	if fromCard {
		arg0 = 1
	}
	hdr, _, err := c.Submit(NKNPrbCmdJobStart, 0, [4]uint64{arg0}, nil)
	return hdr, err
}

// JobStatus queries CMD_JOB_STATUS (19) and returns the 64 B NKNR header snapshot.
func (c *ProbeClient) JobStatus() (NKNRHeader, error) {
	_, pay, err := c.Submit(NKNPrbCmdJobStatus, 0, [4]uint64{}, nil)
	if err != nil {
		return NKNRHeader{}, err
	}
	return DecodeNKNRHeader(pay)
}

// JobAbort sends CMD_JOB_ABORT (20), forcing immediate override restore on camera.
func (c *ProbeClient) JobAbort() (NKNRHeader, error) {
	_, pay, err := c.Submit(NKNPrbCmdJobAbort, 0, [4]uint64{}, nil)
	if err != nil {
		return NKNRHeader{}, err
	}
	if len(pay) >= int(NKNRHdrSize) {
		return DecodeNKNRHeader(pay)
	}
	return NKNRHeader{}, nil
}

// PullJobResult reads the completed (or in-progress) NKNR packet from JOB_OUT (0x0e_101B_0000).
func (c *ProbeClient) PullJobResult() (*JobResultReport, error) {
	if c.hasNativePTP() {
		full, err := c.nativeReadJobOut(0, 0)
		if err != nil {
			return nil, fmt.Errorf("read NKNR via 0x94F0: %w", err)
		}
		rep, err := DecodeJobResult(full)
		if err != nil {
			return nil, err
		}
		rep.Source = "live_native_ptp"
		return rep, nil
	}
	var hdrRaw []byte
	if err := c.withMaint(func() error {
		var rerr error
		hdrRaw, rerr = ReadRAM(c.sess, c.b, NKNProbeJobOutVA, uint64(NKNRHdrSize), false)
		return rerr
	}); err != nil {
		return nil, fmt.Errorf("read NKNR header @ 0x%010x: %w", NKNProbeJobOutVA, err)
	}
	hdr, err := DecodeNKNRHeader(hdrRaw)
	if err != nil {
		return nil, err
	}
	if hdr.TotalLen < NKNRHdrSize || hdr.TotalLen > NKNProbeJobOutSize {
		return nil, fmt.Errorf("NKNR total_len=%d out of range [%d..%d]", hdr.TotalLen, NKNRHdrSize, NKNProbeJobOutSize)
	}

	full := make([]byte, 0, hdr.TotalLen)
	full = append(full, hdrRaw...)
	const sliceMax uint32 = 16384
	for off := NKNRHdrSize; off < hdr.TotalLen; off += sliceMax {
		chunk := hdr.TotalLen - off
		if chunk > sliceMax {
			chunk = sliceMax
		}
		var part []byte
		if err := c.withMaint(func() error {
			var rerr error
			part, rerr = ReadRAM(c.sess, c.b, NKNProbeJobOutVA+uint64(off), uint64(chunk), false)
			return rerr
		}); err != nil {
			return nil, fmt.Errorf("read NKNR body @ +0x%x: %w", off, err)
		}
		full = append(full, part...)
	}

	rep, err := DecodeJobResult(full)
	if err != nil {
		return nil, err
	}
	rep.Source = "live_job_out"
	return rep, nil
}

// RunJob uploads an NKNJ packet, starts autonomous execution on Core 1, polls
// JobStatus outside 0xF001 until terminal state (aborting cleanly on ctx cancel),
// and pulls + decodes the full NKNR result packet.
func (c *ProbeClient) RunJob(ctx context.Context, spec JobSpec, pollInterval time.Duration, progress io.Writer) (*JobResultReport, error) {
	pkt, err := EncodeJobPacket(spec)
	if err != nil {
		return nil, err
	}
	if c.hasNativePTP() {
		// One-shot zero-maint upload + auto_start!
		if err := c.nativeWriteJobIn(pkt, true); err != nil {
			return nil, fmt.Errorf("0x94F1 WRITE_JOB_IN(auto_start): %w", err)
		}
		return c.waitAndPullJob(ctx, spec.TimeoutMs, pollInterval, progress)
	}
	if err := c.UploadJobPacket(pkt); err != nil {
		return nil, err
	}
	return c.startAndWaitJob(ctx, false, spec.TimeoutMs, pollInterval, progress)
}

// RunCardJob starts A:\NKNJOB.BIN on the camera, waits for completion outside 0xF001, and pulls NKNR.
func (c *ProbeClient) RunCardJob(ctx context.Context, timeoutMs uint32, pollInterval time.Duration, progress io.Writer) (*JobResultReport, error) {
	return c.startAndWaitJob(ctx, true, timeoutMs, pollInterval, progress)
}

func (c *ProbeClient) startAndWaitJob(ctx context.Context, fromCard bool, timeoutMs uint32, pollInterval time.Duration, progress io.Writer) (*JobResultReport, error) {
	if _, err := c.JobStart(fromCard); err != nil {
		return nil, fmt.Errorf("CMD_JOB_START(from_card=%v): %w", fromCard, err)
	}
	return c.waitAndPullJob(ctx, timeoutMs, pollInterval, progress)
}

func (c *ProbeClient) waitAndPullJob(ctx context.Context, timeoutMs uint32, pollInterval time.Duration, progress io.Writer) (*JobResultReport, error) {
	if pollInterval <= 0 {
		pollInterval = 200 * time.Millisecond
	}
	if timeoutMs == 0 {
		timeoutMs = NKNJDefaultTimeoutMs
	}

	deadline := time.Now().Add(time.Duration(timeoutMs+5000) * time.Millisecond)
	for {
		st, err := c.JobStatus()
		if err != nil {
			return nil, fmt.Errorf("CMD_JOB_STATUS: %w", err)
		}
		if progress != nil {
			fmt.Fprintf(progress, "  [job 0x%08x] state=%s steps=%d/%d elapsed=%dms status=%s\n",
				st.JobID, st.StateName, st.StepsDone, st.StepCount, st.ElapsedMs, st.StatusName)
		}
		if IsJobTerminalState(st.State) {
			break
		}
		if !time.Now().Before(deadline) {
			_, _ = c.JobAbort()
			return nil, fmt.Errorf("job 0x%08x timed out waiting for completion (last state=%s steps=%d/%d)",
				st.JobID, st.StateName, st.StepsDone, st.StepCount)
		}
		select {
		case <-ctx.Done():
			_, _ = c.JobAbort()
			return nil, ctx.Err()
		case <-time.After(pollInterval):
		}
	}
	return c.PullJobResult()
}

// RunDgoSingleScanAutonomous runs a register-only Single-Stream DGO sweep completely
// autonomously inside one NKNJ packet on Core 1 (zero real-time USB/0xF001 interference).
func (c *ProbeClient) RunDgoSingleScanAutonomous(ctx context.Context, opts DgoSingleScanOptions) (*DgoSingleScanReport, error) {
	cands, err := ResolveDGOScanCandidates(opts.Profile, opts.CustomRegs)
	if err != nil {
		return nil, err
	}
	ttl := opts.TTLVDs
	if ttl == 0 {
		ttl = 6
	}
	if ttl > NKNProbeTApplyMaxTTL {
		ttl = NKNProbeTApplyMaxTTL
	}
	waitMs := uint64(opts.SettleDelay.Milliseconds())
	steps := []JobStepSpec{
		{Op: "chk_slvsec_err"},
		{Op: "dgo_state"},
	}
	// Each candidate gets: write -> settle (wait_vd=2 + optional wait_ms) -> dgo_state -> chk_slvsec_err -> restore.
	candStepStart := make([]int, len(cands))
	for i, cand := range cands {
		candStepStart[i] = len(steps)
		steps = append(steps, JobStepSpec{
			Op:             "spi8_write",
			VDSync:         opts.VDSync,
			ContinueOnFail: true,
			A0:             uint64(cand.Reg),
			A1:             uint64(cand.Val),
			A2:             uint64(cand.Mask) | (uint64(ttl) << 8),
		})
		steps = append(steps, JobStepSpec{Op: "wait_vd", A0: 2})
		if waitMs > 0 {
			steps = append(steps, JobStepSpec{Op: "wait_ms", A0: waitMs})
		}
		steps = append(steps,
			JobStepSpec{Op: "dgo_state", ContinueOnFail: true},
			JobStepSpec{Op: "chk_slvsec_err", ContinueOnFail: true},
			JobStepSpec{Op: "spi8_restore", A0: uint64(cand.Reg), ContinueOnFail: true},
		)
	}

	prof := strings.ToLower(strings.TrimSpace(opts.Profile))
	if prof == "" {
		prof = "safe"
	}
	report := &DgoSingleScanReport{
		StartedAt:   time.Now().UTC().Format(time.RFC3339),
		Profile:     prof,
		CaptureMode: "none(autonomous)",
		VDSync:      opts.VDSync,
		TTLVDs:      ttl,
		OutDir:      opts.OutDir,
	}

	pollInt := 200 * time.Millisecond
	if c.DisableInitialWait && c.PollInterval > 0 {
		pollInt = c.PollInterval
	}
	jobRes, err := c.RunJob(ctx, JobSpec{
		JobID:     0x44474F53, // "DGOS"
		TimeoutMs: NKNJMaxTimeoutMs,
		Steps:     steps,
	}, pollInt, opts.Progress)
	report.CompletedAt = time.Now().UTC().Format(time.RFC3339)
	if err != nil {
		report.ScanError = err.Error()
		return report, err
	}

	report.RestoredOK = jobRes.Header.State == NKNRStateDone || jobRes.Header.Restored > 0
	report.RestoredCount = jobRes.Header.Restored

	recByStep := make(map[uint16]JobResultRecord, len(jobRes.Records))
	for _, r := range jobRes.Records {
		recByStep[r.StepIdx] = r
	}
	if r1, ok := recByStep[1]; ok && r1.DGOState != nil {
		report.InitialState = r1.DGOState
	}

	for i, cand := range cands {
		base := candStepStart[i]
		candCopy := cand
		step := DgoSingleScanStep{
			Index:     i + 1,
			Label:     fmt.Sprintf("reg_%04x_val_%02x", cand.Reg, cand.Val),
			Candidate: &candCopy,
		}
		dgoIdx := uint16(base + 2)
		chkIdx := uint16(base + 3)
		if waitMs > 0 {
			dgoIdx++
			chkIdx++
		}
		if wr, ok := recByStep[uint16(base)]; ok && wr.RC != NKNPrbOK {
			step.Error = ProbeStatusName(wr.RC)
			step.Classification = DGOClassification{Verdict: DGOVerdictLinkErr, Score: 0, Reason: "spi8-write " + ProbeStatusName(wr.RC)}
		} else {
			if dr, ok := recByStep[dgoIdx]; ok && dr.DGOState != nil {
				step.PostReg0084Live = dr.DGOState.Reg0084LiveDesc
				step.PostTopology = dr.DGOState.ReadoutTopology
			}
			if cr, ok := recByStep[chkIdx]; ok && cr.SLVSEC != nil && cr.SLVSEC.NewErrMask != 0 {
				step.LinkErrDelta = uint64(popcount32(cr.SLVSEC.NewErrMask))
				step.Classification = DGOClassification{
					Verdict: DGOVerdictLinkErr,
					Score:   0,
					Reason:  fmt.Sprintf("on-camera CHK_SLVSEC_ERR tripped (mask=0x%08x)", cr.SLVSEC.NewErrMask),
				}
			} else {
				step.Classification = DGOClassification{
					Verdict: DGOVerdictNoData,
					Score:   dgoVerdictScore(DGOVerdictNoData),
					Reason:  "autonomous register-only probe clean (0 SLVS-EC errors)",
				}
			}
		}
		report.Steps = append(report.Steps, step)
	}

	ranked := append([]DgoSingleScanStep(nil), report.Steps...)
	sort.SliceStable(ranked, func(i, j int) bool { return ranked[i].Classification.Score > ranked[j].Classification.Score })
	report.RankedHits = ranked
	if opts.OutDir != "" {
		if mkErr := os.MkdirAll(opts.OutDir, 0o755); mkErr == nil {
			repPath := filepath.Join(opts.OutDir, "dgo_single_report.json")
			report.ReportFile = repPath
			if raw, merr := json.MarshalIndent(report, "", "  "); merr == nil {
				_ = os.WriteFile(repPath, append(raw, '\n'), 0o644)
			}
		}
	}
	return report, nil
}

// RunTimingProbeAutonomous executes a zero-PTP-interference live timing sweep
// inside one autonomous NKNJ packet on Core 1 (with baseline TimingAudit first).
func (c *ProbeClient) RunTimingProbeAutonomous(ctx context.Context, opts TimingProbeOptions) (*TimingProbeReport, error) {
	target := strings.ToLower(strings.TrimSpace(opts.Target))
	switch target {
	case "hmax", "vmax", "xhs", "xvs":
	default:
		return nil, fmt.Errorf("invalid --target %q (want hmax|vmax|xhs|xvs)", opts.Target)
	}
	deltas, err := ParseTimingDeltas(opts.DeltasSpec)
	if err != nil {
		return nil, err
	}
	ttl := opts.TTLVDs
	if ttl == 0 {
		ttl = NKNProbeTApplyDefaultTTL
	}
	if ttl > NKNProbeTApplyMaxTTL {
		return nil, fmt.Errorf("--ttl-vds %d exceeds firmware hard maximum %d", ttl, NKNProbeTApplyMaxTTL)
	}
	frames := opts.Frames
	if frames == 0 {
		frames = 6
	}
	timeoutMs := opts.TimeoutMs
	if timeoutMs == 0 {
		timeoutMs = 1000
	}

	baseAudit, err := c.RunTimingAudit(frames, timeoutMs)
	if err != nil {
		return nil, fmt.Errorf("baseline timing-audit failed: %w", err)
	}
	isH := target == "hmax" || target == "xhs"
	var baseTicks, safeFloor uint32
	if isH {
		baseTicks = baseAudit.LiveTGHMAX
		if baseTicks == 0 {
			baseTicks = uint32(baseAudit.Measure.CtxHMAX)
		}
		if baseTicks == 0 && baseAudit.ModeSpec != nil {
			baseTicks = baseAudit.ModeSpec.HMAXTicks
		}
		safeFloor = IMX609MinSafeHMAXTicks
		if half := baseTicks / 2; half > safeFloor {
			safeFloor = half
		}
	} else {
		baseTicks = baseAudit.LiveTGVMAX
		if baseTicks == 0 {
			baseTicks = uint32(baseAudit.Measure.CtxVMAX)
		}
		if baseTicks == 0 && baseAudit.ModeSpec != nil {
			baseTicks = baseAudit.ModeSpec.VMAXLines
		}
		safeFloor = 100
		if baseAudit.ModeSpec != nil && baseAudit.ModeSpec.ActiveHLines > 0 {
			if minV := baseAudit.ModeSpec.ActiveHLines + 16; minV > safeFloor {
				safeFloor = minV
			}
		}
		if half := baseTicks / 2; half > safeFloor {
			safeFloor = half
		}
	}
	if baseTicks == 0 {
		return nil, fmt.Errorf("could not determine baseline %s tick count", target)
	}

	steps := []JobStepSpec{{Op: "chk_slvsec_err"}}
	type stepMeta struct {
		delta       TimingDelta
		targetTicks uint32
		clamped     bool
		applyIdx    uint16
		measIdx     uint16
		chkIdx      uint16
	}
	metas := make([]stepMeta, 0, len(deltas))
	for _, d := range deltas {
		tTicks, clamped, derr := ApplyTimingDelta(baseTicks, d, safeFloor, 0xFFFF)
		if derr != nil {
			return nil, derr
		}
		reqFlags := NKNPrbFlagTGTrig
		if opts.AbortOnErr {
			reqFlags |= NKNPrbFlagAbortOnErr
		}
		req := TimingApplyRequest{TTLVDs: ttl, FallbackMs: 5000, Flags: reqFlags}
		if isH {
			hm1 := tTicks - 1
			req.MMIO = []TimingApplyMMIOReq{
				{Addr: SC2007TGCh1HMAXAddr, Val: (hm1 << 16) | (hm1 & 0xFFFF), Mask: 0xFFFFFFFF},
				{Addr: SC2007TGCh1AltHAddr, Val: hm1 << 16, Mask: 0xFFFF0000},
			}
		} else {
			req.MMIO = []TimingApplyMMIOReq{{Addr: SC2007TGCh1VMAXAddr, Val: tTicks - 1, Mask: 0xFFFFFFFF}}
			if target == "vmax" {
				req.Flags |= NKNPrbFlagVDSync
				req.Spi8 = []TimingApplySpi8Req{
					{Reg: 0x0B39, Val: uint8(tTicks & 0xFF), Mask: 0xFF},
					{Reg: 0x0B3A, Val: uint8((tTicks >> 8) & 0xFF), Mask: 0xFF},
				}
			}
		}
		applyIdx := uint16(len(steps))
		measIdx := applyIdx + 1
		chkIdx := applyIdx + 2
		metas = append(metas, stepMeta{delta: d, targetTicks: tTicks, clamped: clamped, applyIdx: applyIdx, measIdx: measIdx, chkIdx: chkIdx})
		steps = append(steps,
			JobStepSpec{Op: "timing_apply_ttl", TimingApply: &req, ContinueOnFail: !opts.AbortOnErr},
			JobStepSpec{Op: "timing_measure", A0: uint64(frames), A1: uint64(timeoutMs), ContinueOnFail: !opts.AbortOnErr},
			JobStepSpec{Op: "chk_slvsec_err", AbortOnErr: opts.AbortOnErr, ContinueOnFail: !opts.AbortOnErr},
			JobStepSpec{Op: "spi8_restore", A0: uint64(NKNProbeRestoreAll), ContinueOnFail: true},
		)
	}

	report := &TimingProbeReport{
		StartedAt:        time.Now().UTC().Format(time.RFC3339),
		Target:           target,
		ArchitectureNote: "Autonomous on-camera NKNJ batch timing sweep (zero USB/0xF001 interference, mandatory firmware auto-restore)",
		DeltasSpec:       opts.DeltasSpec,
		TTLVDs:           ttl,
		FramesPerStep:    frames,
		CaptureMode:      "none(autonomous)",
		AbortOnErr:       opts.AbortOnErr,
		OutDir:           opts.OutDir,
		Baseline:         baseAudit,
		BaseTicks:        baseTicks,
		SafeFloorTicks:   safeFloor,
		BestCleanIndex:   -1,
		FastestReadoutMs: baseAudit.Budget.ActiveReadoutMs,
		MaxCleanFPS:      baseAudit.Budget.MeasuredFPS,
	}
	if report.FastestReadoutMs > 0 {
		report.FastestReadoutInvS = 1000.0 / report.FastestReadoutMs
	}

	pollInt := 200 * time.Millisecond
	if c.DisableInitialWait && c.PollInterval > 0 {
		pollInt = c.PollInterval
	}
	jobRes, err := c.RunJob(ctx, JobSpec{
		JobID:     0x54505242, // "TPRB"
		TimeoutMs: NKNJMaxTimeoutMs,
		Steps:     steps,
	}, pollInt, opts.Progress)
	report.CompletedAt = time.Now().UTC().Format(time.RFC3339)
	if err != nil {
		report.ProbeError = err.Error()
		return report, err
	}

	report.RestoredOK = true
	report.RestoredCount = jobRes.Header.Restored
	if jobRes.Header.Status == NKNPrbErrSLVSEC {
		report.AbortedOnError = true
	}

	recByStep := make(map[uint16]JobResultRecord, len(jobRes.Records))
	for _, r := range jobRes.Records {
		recByStep[r.StepIdx] = r
	}

	baseRS := baseAudit.Budget.ActiveReadoutMs
	baseFPS := baseAudit.Budget.MeasuredFPS
	for i, m := range metas {
		apRec, ran := recByStep[m.applyIdx]
		if !ran {
			break // aborted early on an earlier step!
		}
		step := TimingProbeStep{
			Index:       i + 1,
			Delta:       m.delta,
			BaseTicks:   baseTicks,
			TargetTicks: m.targetTicks,
			Clamped:     m.clamped,
			ApplyResp:   apRec.TimingApply,
		}
		if apRec.RC != NKNPrbOK {
			step.Verdict = "APPLY_ERR"
			step.Error = ProbeStatusName(apRec.RC)
			report.Steps = append(report.Steps, step)
			continue
		}
		if mr, ok := recByStep[m.measIdx]; ok && mr.Timing != nil {
			step.Measure = mr.Timing
			effH, effV := m.targetTicks, baseAudit.Budget.TotalVLines
			if !isH {
				effH, effV = baseAudit.Budget.LinePeriodTicks, m.targetTicks
			}
			step.Budget = ComputeTimingBudget(baseAudit.ModeSpec, effH, effV,
				float64(mr.Timing.VDPeriodAvgUs), float64(mr.Timing.SOFToEOFAvgUs), float64(mr.Timing.VBlankAvgUs))
			if baseRS > 0 && step.Budget.ActiveReadoutMs > 0 {
				step.ReadoutSpeedupPc = 100.0 * (baseRS - step.Budget.ActiveReadoutMs) / baseRS
			}
			if baseFPS > 0 && step.Budget.MeasuredFPS > 0 {
				step.FPSSpeedupPct = 100.0 * (step.Budget.MeasuredFPS - baseFPS) / baseFPS
			}
		}
		if cr, ok := recByStep[m.chkIdx]; ok {
			if cr.SLVSEC != nil && cr.SLVSEC.NewErrMask != 0 {
				step.LinkErrDelta = uint64(popcount32(cr.SLVSEC.NewErrMask))
			}
			if cr.RC == NKNPrbErrSLVSEC {
				step.FWAutoAborted = true
			}
		}
		switch {
		case step.FWAutoAborted || step.LinkErrDelta > 0:
			step.Clean = false
			step.Verdict = "LINK_ERR"
			report.AbortedOnError = true
		case step.ReadoutSpeedupPc > 0.5 || step.FPSSpeedupPct > 0.5:
			step.Clean = true
			step.Verdict = "CLEAN_SPEEDUP"
		default:
			step.Clean = true
			step.Verdict = "CLEAN_NO_CHANGE"
		}
		if step.Clean && step.Budget != nil {
			if step.Budget.ActiveReadoutMs > 0 && (report.BestCleanIndex < 0 || step.Budget.ActiveReadoutMs < report.FastestReadoutMs) {
				report.BestCleanIndex = step.Index
				report.FastestReadoutMs = step.Budget.ActiveReadoutMs
				report.FastestReadoutInvS = 1000.0 / step.Budget.ActiveReadoutMs
				report.MaxCleanSpeedupPct = step.ReadoutSpeedupPc
			}
			if step.Budget.MeasuredFPS > report.MaxCleanFPS {
				report.MaxCleanFPS = step.Budget.MeasuredFPS
			}
		}
		report.Steps = append(report.Steps, step)
	}

	if opts.OutDir != "" {
		if mkErr := os.MkdirAll(opts.OutDir, 0o755); mkErr == nil {
			repPath := filepath.Join(opts.OutDir, "timing_probe_report.json")
			report.ReportFile = repPath
			if raw, merr := json.MarshalIndent(report, "", "  "); merr == nil {
				_ = os.WriteFile(repPath, append(raw, '\n'), 0o644)
			}
		}
	}
	return report, nil
}

// PrintJobResult renders a concise human-readable NKNR summary to w.
func PrintJobResult(w io.Writer, rep *JobResultReport) {
	if w == nil || rep == nil {
		return
	}
	h := rep.Header
	fmt.Fprintf(w, "Nikon Z 8 Autonomous Batch Job Result (NKNR v%d, job_id=0x%08x)\n", h.Version, h.JobID)
	fmt.Fprintf(w, "  State / Status : %s (%s, rc=%d) | steps=%d/%d | elapsed=%dms\n",
		h.StateName, h.StatusName, h.Status, h.StepsDone, h.StepCount, h.ElapsedMs)
	fmt.Fprintf(w, "  Safety / Size  : restored=%d slvsec_mask=0x%08x from_card=%v total=%dB crc32=%s (valid=%v)\n",
		h.Restored, h.SLVSECMask, h.FromCard, h.TotalLen, h.CRC32Hex, rep.CRCValid)
	if h.FailStep != 0xFFFFFFFF {
		fmt.Fprintf(w, "  Failing Step   : #%d\n", h.FailStep)
	}
	for _, r := range rep.Records {
		detail := fmt.Sprintf("len=%dB", r.DataLen)
		switch {
		case r.TimingAudit != nil:
			detail = fmt.Sprintf("mode=#%d VD_avg=%dus med=%dus TG=%dx%d link_errs=%d",
				r.TimingAudit.Budget.ModeID, r.TimingAudit.Measure.VDPeriodAvgUs, r.TimingAudit.Measure.VDPeriodMedUs,
				r.TimingAudit.LiveTGHMAX, r.TimingAudit.LiveTGVMAX, r.TimingAudit.LinkErrTotal)
		case r.DGOState != nil:
			detail = fmt.Sprintf("topo=%s 0x0084=%s ram_vd=%d link_errs=%d",
				r.DGOState.ReadoutTopology, r.DGOState.Reg0084LiveDesc, r.DGOState.RAMVDCnt, r.DGOState.LinkErrTotal)
		case r.SLVSEC != nil:
			detail = fmt.Sprintf("new_err_mask=0x%08x", r.SLVSEC.NewErrMask)
		case r.Spi8Write != nil:
			detail = fmt.Sprintf("prev=0x%02x -> applied=0x%02x slot=%d",
				r.Spi8Write.PrevVal, r.Spi8Write.AppliedVal, r.Spi8Write.SlotIdx)
		case r.Uint32Val != nil:
			detail = fmt.Sprintf("val=0x%08x (%d)", *r.Uint32Val, *r.Uint32Val)
		case len(r.MMIOScan) > 0:
			valid, faults := 0, 0
			for _, e := range r.MMIOScan {
				if e.Faulted {
					faults++
				} else {
					valid++
				}
			}
			detail = fmt.Sprintf("words=%d (valid=%d fault=%d)", len(r.MMIOScan), valid, faults)
		case len(r.Spi8Records) > 0:
			detail = fmt.Sprintf("spi8_ring_records=%d", len(r.Spi8Records))
		case r.PatchAudit != nil:
			detail = fmt.Sprintf("active=%d ok=%d rev=%d clob=%d fault=%d",
				r.PatchAudit.TotalActive, r.PatchAudit.OKCount, r.PatchAudit.RevertedCount,
				r.PatchAudit.ClobberedCount, r.PatchAudit.FaultCount)
		case r.Health != nil:
			detail = fmt.Sprintf("ticks=%d patches=%d crashes=%d mode=%d %dx%d",
				r.Health.LoopTicks, r.Health.ActivePatches, r.Health.NKCRCrashCount,
				r.Health.CtxMode, r.Health.CtxHMAX, r.Health.CtxVMAX)
		}
		fmt.Fprintf(w, "  [%2d] +%5dms %-17s %-11s | %s\n", r.StepIdx, r.TimeMs, r.OpName, r.RCName, detail)
	}
}
