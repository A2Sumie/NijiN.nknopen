// Package sapp provides SimDevice, a deterministic in-memory NKNS v1 server
// modelling EXPEED 7 sparse 128 MiB NOR flash (with authentic erase/AND-only
// program semantics and boot+tail danger protection), ANAND NAND (superblock +
// NISI at LPN 0), exception-trapped MEM_READ, and NKNREC.TXT offline recovery.
package sapp

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"nknopen/internal/cardprep"
	"nknopen/internal/sappimg"
)

const (
	simBuildTag        = "nknopen-sim-v1"
	simAnandSig        = ".__ANAND_DEVICE_DRIVER_SIG_TJ__."
	simSnorXIPBase     = uint64(0x40000000)
	simDramBase        = uint64(0x0a00000000)
	simDramSize        = uint64(0x40000000)
	simPayloadRAMSize  = uint64(0x00100000)
	simDefaultMappedLP = uint32(16)
	simDataBasePhys    = uint32(0x0400)
)

// SimDevice is an in-memory NKNS v1 server for deterministic unit testing and
// `nknopen sapp --port sim ...` local verification.
type SimDevice struct {
	mu          sync.Mutex
	model       sappimg.ModelSpec
	units       map[uint32][]byte // sparse modified/seeded NOR units
	lastErr     uint32
	norErases   uint32
	norPrograms uint32
	cardReady   bool
	cardDir     string
	cardFiles   map[string][]byte
	nandReady   bool
	nandSBSeq   uint64
	mappedLPNs  uint32
	simMem32    map[uint64]uint32
	dispReady   bool
	dispBLOn    bool
	dispFrames  uint32
	dispPattern uint8
	i2cRegs     map[uint16]byte
	spi9Words   []uint16
}

// NewSimDevice creates a deterministic EXPEED 7 simulator for modelName (e.g. "Z8").
func NewSimDevice(modelName string) (*SimDevice, error) {
	m, ok := sappimg.ModelByName(modelName)
	if !ok {
		return nil, fmt.Errorf("%w: %q", sappimg.ErrUnknownModel, modelName)
	}
	s := &SimDevice{
		model:      m,
		units:      make(map[uint32][]byte),
		cardReady:  true,
		cardFiles:  make(map[string][]byte),
		nandReady:  true,
		nandSBSeq:  1,
		mappedLPNs: simDefaultMappedLP,
		simMem32:   make(map[uint64]uint32),
		i2cRegs:    map[uint16]byte{0x3E00: 0x0F, 0x3E01: 0x0F},
	}
	// Seed first EG unit with a synthetic valid AArch64 EG stub so pre-existing
	// NOR is non-blank and requires real erase-before-program.
	eg0 := make([]byte, m.NORUnitSize)
	for i := range eg0 {
		eg0[i] = 0xFF
	}
	binary.LittleEndian.PutUint32(eg0[0:4], 0x14000004) // B +0x10
	for off := 4; off < 512; off += 4 {
		binary.LittleEndian.PutUint32(eg0[off:off+4], 0xD503201F) // NOP
	}
	s.units[m.EGUnitStart] = eg0
	// For Z8 simulator, seed Cave #0 (0x196000..0x1FFFFF = 0x00) and the
	// stock v3.12 Task 1 hook word at 0xD6AFB8 (0x97D06B72) so surgical 8 KiB
	// install/uninstall + 4 KiB canary self-tests run with real NOR physics.
	if m.Disc == 0x02 {
		for off := uint32(0x190000); off < 0x200000; off += m.NORUnitSize {
			uIdx := off / m.NORUnitSize
			u := make([]byte, m.NORUnitSize)
			if off == 0x190000 {
				for i := 0; i < 0x6000; i++ {
					u[i] = byte(0x33 ^ (i & 0xFF))
				}
			}
			s.units[uIdx] = u
		}
		hookUnit := uint32(0x00D6A000) / m.NORUnitSize
		hu := make([]byte, m.NORUnitSize)
		for i := range hu {
			hu[i] = byte(0x5A ^ (i & 0xFF))
		}
		hookInUnit := uint32(0x00D6AFB8) % m.NORUnitSize
		binary.LittleEndian.PutUint32(hu[hookInUnit:hookInUnit+4], 0x97D06B72)
		s.units[hookUnit] = hu
	}
	return s, nil
}

// AttachCardDir backs the simulated FAT32 card root with a host directory.
func (s *SimDevice) AttachCardDir(dir string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cardDir = dir
	s.cardReady = true
}

// SetCardFile places an in-memory file (e.g. "NKNREC.TXT", "EG_STOCK.BIN") in
// the simulated card root.
func (s *SimDevice) SetCardFile(name string, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]byte, len(data))
	copy(cp, data)
	s.cardFiles[strings.ToUpper(name)] = cp
	s.cardReady = true
}

// StartPipe launches Serve in a background goroutine over an in-memory pipe and
// returns the client-side connection.
func (s *SimDevice) StartPipe() io.ReadWriteCloser {
	client, server := NewPipeConn()
	go func() {
		defer server.Close()
		_ = s.Serve(server)
	}()
	return client
}

// Serve runs the NKNS v1 frame dispatch loop until rwc reaches EOF or closes.
func (s *SimDevice) Serve(rwc io.ReadWriteCloser) error {
	for {
		req, err := ReadFrame(rwc)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) {
				return nil
			}
			return err
		}
		resp := s.handleFrame(req)
		if err := WriteFrame(rwc, resp); err != nil {
			return err
		}
	}
}

func (s *SimDevice) handleFrame(req Frame) Frame {
	s.mu.Lock()
	defer s.mu.Unlock()

	okResp := func(payload []byte) Frame {
		return Frame{
			Version: ProtoVersion,
			Flags:   FlagResp,
			Opcode:  req.Opcode,
			Seq:     req.Seq,
			Payload: payload,
		}
	}
	errResp := func(code StatusCode, detail string) Frame {
		s.lastErr = uint32(code)
		return Frame{
			Version: ProtoVersion,
			Flags:   FlagResp | FlagErr,
			Opcode:  req.Opcode,
			Seq:     req.Seq,
			Payload: EncodeErrorPayload(code, detail),
		}
	}

	switch req.Opcode {
	case OpHello:
		var out [64]byte
		out[0] = s.model.Disc
		out[1] = 0 // qual_level = 0 (sim)
		binary.LittleEndian.PutUint16(out[2:4], 0x1EFF) // + bit11 CapNorErase4K + bit12 CapDispDebug
		binary.LittleEndian.PutUint32(out[4:8], 0)
		binary.LittleEndian.PutUint32(out[8:12], s.model.NORSize)
		binary.LittleEndian.PutUint32(out[12:16], s.model.NORUnitSize)
		binary.LittleEndian.PutUint32(out[16:20], s.model.BootEndOffset())
		binary.LittleEndian.PutUint32(out[20:24], s.model.EGEndOffset())
		binary.LittleEndian.PutUint32(out[24:28], s.model.NANDBlocks)
		binary.LittleEndian.PutUint32(out[28:32], s.model.NANDPagesPerBlk)
		copy(out[32:64], simBuildTag)
		return okResp(out[:])

	case OpStatus:
		bootCRC, _ := s.hashNORRange(0, s.model.BootEndOffset())
		var out [24]byte
		binary.LittleEndian.PutUint32(out[0:4], s.lastErr)
		binary.LittleEndian.PutUint32(out[4:8], bootCRC)
		binary.LittleEndian.PutUint32(out[8:12], s.norErases)
		binary.LittleEndian.PutUint32(out[12:16], s.norPrograms)
		if s.cardReady {
			binary.LittleEndian.PutUint32(out[16:20], 1)
		}
		if s.nandReady {
			binary.LittleEndian.PutUint32(out[20:24], 1)
		}
		return okResp(out[:])

	case OpNorRead:
		if len(req.Payload) != 8 {
			return errResp(StatusBadArg, "NOR_READ requires 8B payload")
		}
		off := binary.LittleEndian.Uint32(req.Payload[0:4])
		length := binary.LittleEndian.Uint32(req.Payload[4:8])
		if length == 0 || length > MaxNorReadFastLen || uint64(off)+uint64(length) > uint64(s.model.NORSize) {
			return errResp(StatusBadArg, "NOR_READ range invalid")
		}
		return okResp(s.readNORRange(off, length))

	case OpNorCRC32:
		if len(req.Payload) != 8 {
			return errResp(StatusBadArg, "NOR_CRC32 requires 8B payload")
		}
		off := binary.LittleEndian.Uint32(req.Payload[0:4])
		length := binary.LittleEndian.Uint32(req.Payload[4:8])
		if length == 0 || uint64(off)+uint64(length) > uint64(s.model.NORSize) {
			return errResp(StatusBadArg, "NOR_CRC32 range invalid")
		}
		crcVal, _ := s.hashNORRange(off, length)
		var out [4]byte
		binary.LittleEndian.PutUint32(out[0:4], crcVal)
		return okResp(out[:])

	case OpNorHash:
		if len(req.Payload) != 8 {
			return errResp(StatusBadArg, "NOR_HASH requires 8B payload")
		}
		off := binary.LittleEndian.Uint32(req.Payload[0:4])
		length := binary.LittleEndian.Uint32(req.Payload[4:8])
		if length == 0 || uint64(off)+uint64(length) > uint64(s.model.NORSize) {
			return errResp(StatusBadArg, "NOR_HASH range invalid")
		}
		crcVal, shaVal := s.hashNORRange(off, length)
		var out [36]byte
		binary.LittleEndian.PutUint32(out[0:4], crcVal)
		copy(out[4:36], shaVal[:])
		return okResp(out[:])

	case OpNorEraseUnit:
		if len(req.Payload) != 12 {
			return errResp(StatusBadArg, "NOR_ERASE_UNIT requires 12B payload")
		}
		unitIdx := binary.LittleEndian.Uint32(req.Payload[0:4])
		liveCRC := binary.LittleEndian.Uint32(req.Payload[4:8])
		flags := binary.LittleEndian.Uint32(req.Payload[8:12])
		if !s.model.IsValidUnit(unitIdx) {
			return errResp(StatusBadArg, "unit index out of range")
		}
		if s.model.IsBootDangerUnit(unitIdx) {
			return errResp(StatusDangerBlocked, "BootFW danger unit erase permanently refused")
		}
		if s.model.IsTailDangerUnit(unitIdx) && (flags&FlagAllowTailDanger) == 0 {
			return errResp(StatusDangerBlocked, "calibration tail danger unit requires ALLOW_TAIL_DANGER")
		}
		actualCRC, _ := s.hashNORRange(unitIdx*s.model.NORUnitSize, s.model.NORUnitSize)
		if liveCRC != actualCRC {
			return errResp(StatusCRCMismatch, fmt.Sprintf("live unit CRC 0x%08x != supplied 0x%08x", actualCRC, liveCRC))
		}
		s.eraseUnitLocked(unitIdx)
		var out [8]byte
		binary.LittleEndian.PutUint32(out[0:4], unitIdx)
		binary.LittleEndian.PutUint32(out[4:8], 1)
		return okResp(out[:])

	case OpNorErase4K:
		if len(req.Payload) != 12 {
			return errResp(StatusBadArg, "NOR_ERASE_4K requires 12B payload")
		}
		off := binary.LittleEndian.Uint32(req.Payload[0:4])
		liveCRC := binary.LittleEndian.Uint32(req.Payload[4:8])
		flags := binary.LittleEndian.Uint32(req.Payload[8:12])
		const sub4K uint32 = 4096
		if off%sub4K != 0 || uint64(off)+uint64(sub4K) > uint64(s.model.NORSize) {
			return errResp(StatusBadArg, "NOR_ERASE_4K offset alignment/range invalid")
		}
		if off < s.model.BootEndOffset() {
			return errResp(StatusDangerBlocked, "BootFW danger range erase permanently refused")
		}
		if off+sub4K > s.model.EGEndOffset() && (flags&FlagAllowTailDanger) == 0 {
			return errResp(StatusDangerBlocked, "calibration tail danger range requires ALLOW_TAIL_DANGER")
		}
		actualCRC, _ := s.hashNORRange(off, sub4K)
		if liveCRC != actualCRC {
			return errResp(StatusCRCMismatch, fmt.Sprintf("live 4K CRC 0x%08x != supplied 0x%08x", actualCRC, liveCRC))
		}
		s.eraseSubsector4KLocked(off)
		var out [8]byte
		binary.LittleEndian.PutUint32(out[0:4], off)
		binary.LittleEndian.PutUint32(out[4:8], 1)
		return okResp(out[:])

	case OpNorProgramPage:
		if len(req.Payload) <= 8 {
			return errResp(StatusBadArg, "NOR_PROGRAM_PAGE missing data")
		}
		off := binary.LittleEndian.Uint32(req.Payload[0:4])
		flags := binary.LittleEndian.Uint32(req.Payload[4:8])
		data := req.Payload[8:]
		if len(data) == 0 || len(data) > MaxNorPageLen || off%4 != 0 || (off%MaxNorPageLen)+uint32(len(data)) > MaxNorPageLen {
			return errResp(StatusBadArg, "NOR_PROGRAM_PAGE alignment/length invalid")
		}
		if uint64(off)+uint64(len(data)) > uint64(s.model.NORSize) {
			return errResp(StatusBadArg, "NOR_PROGRAM_PAGE out of NOR bounds")
		}
		unitIdx := off / s.model.NORUnitSize
		if s.model.IsBootDangerUnit(unitIdx) {
			return errResp(StatusDangerBlocked, "BootFW danger unit program permanently refused")
		}
		if s.model.IsTailDangerUnit(unitIdx) && (flags&FlagAllowTailDanger) == 0 {
			return errResp(StatusDangerBlocked, "calibration tail danger unit requires ALLOW_TAIL_DANGER")
		}
		readbackCRC, ok := s.programPageLocked(off, data)
		if !ok {
			return errResp(StatusVerifyFailed, "NOR AND-only program readback mismatch (unit not erased)")
		}
		var out [12]byte
		binary.LittleEndian.PutUint32(out[0:4], off)
		binary.LittleEndian.PutUint32(out[4:8], uint32(len(data)))
		binary.LittleEndian.PutUint32(out[8:12], readbackCRC)
		return okResp(out[:])

	case OpNorVerifyBoot:
		bootCRC, bootSHA := s.hashNORRange(0, s.model.BootEndOffset())
		tailStart := s.model.TailStartOffset()
		tailCRC, _ := s.hashNORRange(tailStart, s.model.NORSize-tailStart)
		var out [40]byte
		binary.LittleEndian.PutUint32(out[0:4], bootCRC)
		copy(out[4:36], bootSHA[:])
		binary.LittleEndian.PutUint32(out[36:40], tailCRC)
		return okResp(out[:])

	case OpNandInfo:
		var out [28]byte
		if s.nandReady {
			binary.LittleEndian.PutUint32(out[0:4], 1)
		}
		binary.LittleEndian.PutUint32(out[4:8], s.model.NANDBlocks)
		binary.LittleEndian.PutUint32(out[8:12], sappimg.NANDMaxLogicalPages)
		binary.LittleEndian.PutUint32(out[12:16], s.mappedLPNs)
		binary.LittleEndian.PutUint64(out[16:24], s.nandSBSeq)
		copy(out[24:28], "NISI")
		return okResp(out[:])

	case OpNandReadPhys:
		if len(req.Payload) != 4 {
			return errResp(StatusBadArg, "NAND_READ_PHYS requires 4B payload")
		}
		if !s.nandReady {
			return errResp(StatusMediaNotReady, "NAND not ready")
		}
		phys := binary.LittleEndian.Uint32(req.Payload[0:4])
		if phys >= s.model.NANDBlocks*s.model.NANDPagesPerBlk {
			return errResp(StatusBadArg, "phys_page out of range")
		}
		return okResp(s.readNANDPhys(phys))

	case OpNandReadLogical:
		if len(req.Payload) != 4 {
			return errResp(StatusBadArg, "NAND_READ_LOGICAL requires 4B payload")
		}
		if !s.nandReady {
			return errResp(StatusMediaNotReady, "NAND not ready")
		}
		lpn := binary.LittleEndian.Uint32(req.Payload[0:4])
		if lpn >= sappimg.NANDMaxLogicalPages {
			return errResp(StatusBadArg, "lpn out of range")
		}
		return okResp(s.readNANDLogical(lpn))

	case OpNandReadPhysMulti:
		if len(req.Payload) != 8 {
			return errResp(StatusBadArg, "NAND_READ_PHYS_MULTI requires 8B payload")
		}
		if !s.nandReady {
			return errResp(StatusMediaNotReady, "NAND not ready")
		}
		start := binary.LittleEndian.Uint32(req.Payload[0:4])
		count := binary.LittleEndian.Uint32(req.Payload[4:8])
		maxPages := s.model.NANDBlocks * s.model.NANDPagesPerBlk
		if count == 0 || count > MaxNandPhysMulti || uint64(start)+uint64(count) > uint64(maxPages) {
			return errResp(StatusBadArg, "phys_page range invalid")
		}
		out := make([]byte, 0, int(count)*int(sappimg.NANDPageSize+sappimg.NANDOOBSize))
		for i := uint32(0); i < count; i++ {
			out = append(out, s.readNANDPhys(start+i)...)
		}
		return okResp(out)

	case OpNandReadLogicalMulti:
		if len(req.Payload) != 8 {
			return errResp(StatusBadArg, "NAND_READ_LOGICAL_MULTI requires 8B payload")
		}
		if !s.nandReady {
			return errResp(StatusMediaNotReady, "NAND not ready")
		}
		start := binary.LittleEndian.Uint32(req.Payload[0:4])
		count := binary.LittleEndian.Uint32(req.Payload[4:8])
		if count == 0 || count > MaxNandLogicalMulti || uint64(start)+uint64(count) > uint64(sappimg.NANDMaxLogicalPages) {
			return errResp(StatusBadArg, "lpn range invalid")
		}
		out := make([]byte, 0, int(count)*int(sappimg.NANDPageSize))
		for i := uint32(0); i < count; i++ {
			out = append(out, s.readNANDLogical(start+i)...)
		}
		return okResp(out)

	case OpMemRead:
		if len(req.Payload) != 12 {
			return errResp(StatusBadArg, "MEM_READ requires 12B payload")
		}
		addr := binary.LittleEndian.Uint64(req.Payload[0:8])
		length := binary.LittleEndian.Uint32(req.Payload[8:12])
		if addr%4 != 0 || length < MinMemReadLen || length > MaxMemReadLen || length%4 != 0 {
			return errResp(StatusBadArg, "MEM_READ requires 4B-aligned addr and len in [4..1024]")
		}
		data, fault := s.readSimMem(addr, length)
		if fault {
			s.lastErr = uint32(StatusFaultTrapped)
			return Frame{
				Version: ProtoVersion,
				Flags:   FlagResp | FlagErr,
				Opcode:  req.Opcode,
				Seq:     req.Seq,
				Payload: EncodeFaultPayload(0x96000004, addr, s.model.LoadAddr+0x1680, "EL3 data abort trapped"),
			}
		}
		return okResp(data)

	case OpMemWrite:
		if len(req.Payload) < 16 || (len(req.Payload)-12)%4 != 0 {
			return errResp(StatusBadArg, "MEM_WRITE invalid payload len")
		}
		addr := binary.LittleEndian.Uint64(req.Payload[0:8])
		count := binary.LittleEndian.Uint32(req.Payload[8:12])
		if addr%4 != 0 || count == 0 || count > 64 || len(req.Payload) != int(12+count*4) {
			return errResp(StatusBadArg, "MEM_WRITE invalid addr/count")
		}
		inDram := addr >= simDramBase && addr+uint64(count)*4 <= simDramBase+simDramSize
		inDisp := addr >= 0x15480000 && addr+uint64(count)*4 <= 0x15494000
		if !inDram && !inDisp {
			s.lastErr = uint32(StatusFaultTrapped)
			return Frame{
				Version: ProtoVersion,
				Flags:   FlagResp | FlagErr,
				Opcode:  req.Opcode,
				Seq:     req.Seq,
				Payload: EncodeFaultPayload(0x96000044, addr, s.model.LoadAddr+0x16C0, "EL3 write data abort trapped"),
			}
		}
		var last uint32
		for i := uint32(0); i < count; i++ {
			v := binary.LittleEndian.Uint32(req.Payload[12+i*4 : 16+i*4])
			s.simMem32[addr+uint64(i)*4] = v
			last = v
		}
		var out [8]byte
		binary.LittleEndian.PutUint32(out[0:4], count)
		binary.LittleEndian.PutUint32(out[4:8], last)
		return okResp(out[:])

	case OpDispCtrl:
		if len(req.Payload) != 4 {
			return errResp(StatusBadArg, "DISP_CTRL requires 4B payload")
		}
		action, a0, a1 := req.Payload[0], req.Payload[1], req.Payload[2]
		rc := uint32(StatusOK)
		switch action {
		case DispActionStatus:
		case DispActionInit:
			if a0 != 0 {
				s.dispReady = false
			}
			s.dispReady = true
			s.dispBLOn = true
			s.dispPattern = a1
			s.dispFrames++
		case DispActionPattern:
			if !s.dispReady {
				rc = uint32(StatusMediaNotReady)
			} else {
				s.dispPattern = a0
				s.dispFrames++
			}
		case DispActionBacklight:
			if !s.dispReady {
				rc = uint32(StatusMediaNotReady)
			} else {
				s.dispBLOn = (a0 != 0)
			}
		case DispActionOff:
			s.dispReady = false
			s.dispBLOn = false
		case DispActionPresent, DispActionPanelReinit, DispActionSolidRGB:
			if !s.dispReady {
				rc = uint32(StatusMediaNotReady)
			} else {
				s.dispFrames++
			}
		default:
			return errResp(StatusBadArg, "DISP_CTRL unknown action")
		}
		var flags uint32
		if s.dispReady {
			flags |= (1 << 0) | (1 << 4) | (1 << 6)
		}
		if s.dispBLOn {
			flags |= (1 << 3)
		}
		var out [56]byte
		binary.LittleEndian.PutUint32(out[0:4], rc)
		binary.LittleEndian.PutUint32(out[4:8], flags)
		if s.dispReady {
			binary.LittleEndian.PutUint32(out[8:12], 1024)
			binary.LittleEndian.PutUint32(out[12:16], 682)
			binary.LittleEndian.PutUint32(out[20:24], 5)
			binary.LittleEndian.PutUint64(out[24:32], 0x0A02000000)
			binary.LittleEndian.PutUint32(out[40:44], 0x11)
			binary.LittleEndian.PutUint32(out[44:48], (682<<16)|1024)
		}
		binary.LittleEndian.PutUint32(out[16:20], s.dispFrames)
		binary.LittleEndian.PutUint32(out[32:36], 0x08000000)
		return okResp(out[:])

	case OpDispBus:
		if len(req.Payload) < 4 {
			return errResp(StatusBadArg, "DISP_BUS requires >=4B")
		}
		switch req.Payload[0] {
		case DispBusSPI9Send:
			if len(req.Payload) < 6 || (len(req.Payload)-4)%2 != 0 {
				return errResp(StatusBadArg, "DISP_BUS SPI9 invalid len")
			}
			n := (len(req.Payload) - 4) / 2
			for i := 0; i < n; i++ {
				s.spi9Words = append(s.spi9Words, binary.LittleEndian.Uint16(req.Payload[4+i*2:6+i*2])&0x1FF)
			}
			var out [12]byte
			binary.LittleEndian.PutUint32(out[0:4], uint32(StatusOK))
			binary.LittleEndian.PutUint32(out[4:8], uint32(n))
			binary.LittleEndian.PutUint32(out[8:12], 1<<6)
			return okResp(out[:])
		case DispBusI2C0Write:
			if len(req.Payload) != 4 {
				return errResp(StatusBadArg, "DISP_BUS I2C0_WRITE needs 4B")
			}
			key := (uint16(req.Payload[1]) << 8) | uint16(req.Payload[2])
			s.i2cRegs[key] = req.Payload[3]
			var out [12]byte
			binary.LittleEndian.PutUint32(out[0:4], uint32(StatusOK))
			binary.LittleEndian.PutUint32(out[4:8], 0x0001)
			binary.LittleEndian.PutUint32(out[8:12], 0x0000)
			return okResp(out[:])
		case DispBusI2C0Read:
			if len(req.Payload) != 4 || req.Payload[3] == 0 || req.Payload[3] > 16 {
				return errResp(StatusBadArg, "DISP_BUS I2C0_READ invalid len")
			}
			n := int(req.Payload[3])
			out := make([]byte, 12+n)
			binary.LittleEndian.PutUint32(out[0:4], uint32(StatusOK))
			binary.LittleEndian.PutUint32(out[4:8], 0x0001)
			binary.LittleEndian.PutUint32(out[8:12], 0x0000)
			for i := 0; i < n; i++ {
				key := (uint16(req.Payload[1]) << 8) | uint16(req.Payload[2]+byte(i))
				out[12+i] = s.i2cRegs[key]
			}
			return okResp(out)
		default:
			return errResp(StatusBadArg, "DISP_BUS unknown mode")
		}

	case OpCardInfo:
		var out [13]byte
		if s.cardReady {
			binary.LittleEndian.PutUint32(out[0:4], 1)
			binary.LittleEndian.PutUint32(out[4:8], 2048)
			binary.LittleEndian.PutUint32(out[8:12], 1048576)
			out[12] = 1 // FAT32
		}
		return okResp(out[:])

	case OpCardRunRecovery:
		return s.handleCardRecovery(req, okResp, errResp)

	case OpCardBackup:
		return s.handleCardBackup(req, okResp, errResp)

	default:
		return errResp(StatusUnsupported, fmt.Sprintf("unsupported opcode 0x%04x", req.Opcode))
	}
}

func (s *SimDevice) handleCardRecovery(req Frame, okResp func([]byte) Frame, errResp func(StatusCode, string) Frame) Frame {
	if !s.cardReady {
		return errResp(StatusMediaNotReady, "card not ready")
	}
	rawManifest, ok := s.readCardFile(cardprep.OfflineManifestName)
	if !ok {
		return errResp(StatusMediaNotReady, "NKNREC.TXT not found on card (zero flash writes)")
	}
	man, err := cardprep.ParseRecoveryManifest(rawManifest)
	if err != nil {
		return errResp(StatusBadArg, err.Error())
	}
	reqModel, ok := sappimg.ModelByName(man.Model)
	if !ok || reqModel.Disc != s.model.Disc {
		return errResp(StatusBadArg, fmt.Sprintf("NKNREC MODEL=%s != target %s", man.Model, s.model.Name))
	}
	egRaw, ok := s.readCardFile(man.Image)
	if !ok {
		return errResp(StatusMediaNotReady, fmt.Sprintf("recovery image %s missing", man.Image))
	}

	// Pre-write verification: validate EG header/size and full file SHA-256
	// before touching any NOR erase unit.
	info, err := sappimg.ValidateEG(s.model.Name, egRaw)
	if err != nil {
		return errResp(StatusBadImage, err.Error())
	}
	actualSum := sha256.Sum256(egRaw)
	if hex.EncodeToString(actualSum[:]) != man.SHA256 {
		return errResp(StatusBadImage, "EG image SHA-256 does not match NKNREC.TXT (zero flash writes)")
	}

	payload := egRaw[:info.PayloadSize]
	bootBefore, _ := s.hashNORRange(0, s.model.BootEndOffset())
	tailStart := s.model.TailStartOffset()
	tailBefore, _ := s.hashNORRange(tailStart, s.model.NORSize-tailStart)

	unitSize := s.model.NORUnitSize
	numUnits := (uint32(len(payload)) + unitSize - 1) / unitSize
	unitBuf := make([]byte, unitSize)
	for i := uint32(0); i < numUnits; i++ {
		unitIdx := s.model.EGUnitStart + i
		if !s.model.IsWritableEGUnit(unitIdx) {
			return errResp(StatusDangerBlocked, "offline recovery refused danger unit")
		}
		s.eraseUnitLocked(unitIdx)
		for k := range unitBuf {
			unitBuf[k] = 0xFF
		}
		srcStart := i * unitSize
		srcEnd := srcStart + unitSize
		if srcEnd > uint32(len(payload)) {
			srcEnd = uint32(len(payload))
		}
		copy(unitBuf, payload[srcStart:srcEnd])
		for pOff := uint32(0); pOff < unitSize; pOff += MaxNorPageLen {
			page := unitBuf[pOff : pOff+MaxNorPageLen]
			if isAllFF(page) {
				continue
			}
			if _, ok := s.programPageLocked(unitIdx*unitSize+pOff, page); !ok {
				return errResp(StatusVerifyFailed, "offline recovery program readback failed")
			}
		}
	}

	bootAfter, _ := s.hashNORRange(0, s.model.BootEndOffset())
	tailAfter, _ := s.hashNORRange(tailStart, s.model.NORSize-tailStart)
	if bootAfter != bootBefore || tailAfter != tailBefore {
		return errResp(StatusVerifyFailed, "post-recovery boot/tail CRC drift")
	}

	var out [48]byte
	binary.LittleEndian.PutUint32(out[0:4], uint32(StatusOK))
	binary.LittleEndian.PutUint32(out[4:8], numUnits)
	binary.LittleEndian.PutUint32(out[8:12], bootBefore)
	binary.LittleEndian.PutUint32(out[12:16], bootAfter)
	copy(out[16:48], actualSum[:])
	return okResp(out[:])
}

func (s *SimDevice) readCardFile(name string) ([]byte, bool) {
	up := strings.ToUpper(name)
	if b, ok := s.cardFiles[up]; ok {
		return b, true
	}
	if s.cardDir != "" {
		entries, err := os.ReadDir(s.cardDir)
		if err == nil {
			for _, ent := range entries {
				if !ent.IsDir() && strings.ToUpper(ent.Name()) == up {
					if data, rerr := os.ReadFile(filepath.Join(s.cardDir, ent.Name())); rerr == nil {
						return data, true
					}
				}
			}
		}
	}
	return nil, false
}

func (s *SimDevice) writeCardFile(name string, data []byte) error {
	up := strings.ToUpper(name)
	cp := make([]byte, len(data))
	copy(cp, data)
	s.cardFiles[up] = cp
	if s.cardDir != "" {
		if err := os.MkdirAll(s.cardDir, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(s.cardDir, up), cp, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func (s *SimDevice) handleCardBackup(req Frame, okResp func([]byte) Frame, errResp func(StatusCode, string) Frame) Frame {
	if len(req.Payload) != 12 {
		return errResp(StatusBadArg, "CARD_BACKUP requires 12B payload")
	}
	scopeMask := binary.LittleEndian.Uint32(req.Payload[0:4])
	maxNOR := binary.LittleEndian.Uint32(req.Payload[4:8])
	maxNAND := binary.LittleEndian.Uint32(req.Payload[8:12])
	if scopeMask&CardBackupAll == 0 {
		return errResp(StatusBadArg, "CARD_BACKUP empty scope")
	}
	if !s.cardReady {
		return errResp(StatusMediaNotReady, "card not ready")
	}

	bootCRC, _ := s.hashNORRange(0, s.model.BootEndOffset())
	tailStart := s.model.TailStartOffset()
	tailCRC, _ := s.hashNORRange(tailStart, s.model.NORSize-tailStart)

	var scopeDone, norBytes, norCRC, physPages, physCRC, logPages, logCRC uint32
	var logBuf strings.Builder
	fmt.Fprintf(&logBuf, "NKNOPEN_CARD_BACKUP=1\nMODEL=%s\nBOOT_CRC32=0x%08x\nTAIL_CRC32=0x%08x\n",
		s.model.Name, bootCRC, tailCRC)

	if scopeMask&CardBackupNANDPhys != 0 {
		total := s.model.NANDBlocks * s.model.NANDPagesPerBlk
		if maxNAND > 0 && maxNAND < total {
			total = maxNAND
		} else if maxNAND == 0 && s.cardDir == "" {
			// Keep in-memory sim unit tests fast while preserving real cap semantics.
			total = 64
		}
		h := crc32.NewIEEE()
		buf := make([]byte, 0, int(total)*int(sappimg.NANDPageSize+sappimg.NANDOOBSize))
		for p := uint32(0); p < total; p++ {
			pg := s.readNANDPhys(p)
			_, _ = h.Write(pg)
			buf = append(buf, pg...)
		}
		if err := s.writeCardFile("NAND_PHY.BIN", buf); err != nil {
			return errResp(StatusIOError, err.Error())
		}
		physPages = total
		physCRC = h.Sum32()
		scopeDone |= CardBackupNANDPhys
		fmt.Fprintf(&logBuf, "FILE_NAND_PHY=NAND_PHY.BIN pages=%d crc32=0x%08x\n", physPages, physCRC)
	}

	if scopeMask&CardBackupNANDLogical != 0 && s.nandReady {
		total := s.mappedLPNs
		if total == 0 {
			total = sappimg.NANDMaxLogicalPages
		}
		if maxNAND > 0 && maxNAND < total {
			total = maxNAND
		}
		h := crc32.NewIEEE()
		buf := make([]byte, 0, int(total)*int(sappimg.NANDPageSize))
		for lpn := uint32(0); lpn < total; lpn++ {
			pg := s.readNANDLogical(lpn)
			_, _ = h.Write(pg)
			buf = append(buf, pg...)
		}
		if err := s.writeCardFile("NAND_LOG.BIN", buf); err != nil {
			return errResp(StatusIOError, err.Error())
		}
		logPages = total
		logCRC = h.Sum32()
		scopeDone |= CardBackupNANDLogical
		fmt.Fprintf(&logBuf, "FILE_NAND_LOG=NAND_LOG.BIN pages=%d crc32=0x%08x\n", logPages, logCRC)
	}

	if scopeMask&CardBackupNOR != 0 {
		total := s.model.NORSize
		if maxNOR > 0 && maxNOR < total {
			total = maxNOR
		} else if maxNOR == 0 && s.cardDir == "" {
			total = 65536
		}
		raw := s.readNORRange(0, total)
		if err := s.writeCardFile("NOR_FULL.BIN", raw); err != nil {
			return errResp(StatusIOError, err.Error())
		}
		norBytes = total
		norCRC = crc32.ChecksumIEEE(raw)
		scopeDone |= CardBackupNOR
		fmt.Fprintf(&logBuf, "FILE_NOR=NOR_FULL.BIN bytes=%d crc32=0x%08x\n", norBytes, norCRC)
	}

	logBuf.WriteString("STATUS=OK\n")
	_ = s.writeCardFile("NKNBKP.LOG", []byte(logBuf.String()))

	var out [40]byte
	binary.LittleEndian.PutUint32(out[0:4], uint32(StatusOK))
	binary.LittleEndian.PutUint32(out[4:8], scopeDone)
	binary.LittleEndian.PutUint32(out[8:12], norBytes)
	binary.LittleEndian.PutUint32(out[12:16], norCRC)
	binary.LittleEndian.PutUint32(out[16:20], physPages)
	binary.LittleEndian.PutUint32(out[20:24], physCRC)
	binary.LittleEndian.PutUint32(out[24:28], logPages)
	binary.LittleEndian.PutUint32(out[28:32], logCRC)
	binary.LittleEndian.PutUint32(out[32:36], bootCRC)
	binary.LittleEndian.PutUint32(out[36:40], tailCRC)
	return okResp(out[:])
}

// defaultUnitByte computes a deterministic default byte for sparse untouched NOR
// units: distinct non-0xFF patterns for BootFW & calibration tail, 0xFF for blank EG.
func (s *SimDevice) fillDefaultUnit(unitIdx uint32, dst []byte) {
	if s.model.IsWritableEGUnit(unitIdx) {
		for i := range dst {
			dst[i] = 0xFF
		}
		return
	}
	// Deterministic non-trivial BootFW or calibration-tail fill.
	fill := byte(0xA5 ^ byte(unitIdx&0xFF))
	if s.model.IsTailDangerUnit(unitIdx) {
		fill = byte(0x5A ^ byte(unitIdx&0xFF))
	}
	for i := range dst {
		dst[i] = fill
	}
	// Tag unit index at offset 0 of each danger unit.
	binary.LittleEndian.PutUint32(dst[0:4], unitIdx)
	if unitIdx == 0 {
		copy(dst[4:12], "BOOTFW7\x00")
	} else if unitIdx == s.model.TailDangerStart {
		copy(dst[4:12], "CALTAIL\x00")
	}
}

func (s *SimDevice) getUnitReadOnly(unitIdx uint32, scratch []byte) []byte {
	if u, ok := s.units[unitIdx]; ok {
		return u
	}
	s.fillDefaultUnit(unitIdx, scratch)
	return scratch
}

func (s *SimDevice) ensureUnitMutable(unitIdx uint32) []byte {
	if u, ok := s.units[unitIdx]; ok {
		return u
	}
	u := make([]byte, s.model.NORUnitSize)
	s.fillDefaultUnit(unitIdx, u)
	s.units[unitIdx] = u
	return u
}

func (s *SimDevice) eraseUnitLocked(unitIdx uint32) {
	u := make([]byte, s.model.NORUnitSize)
	for i := range u {
		u[i] = 0xFF
	}
	s.units[unitIdx] = u
	s.norErases++
}

func (s *SimDevice) eraseSubsector4KLocked(off uint32) {
	unitIdx := off / s.model.NORUnitSize
	inUnit := off % s.model.NORUnitSize
	u := s.ensureUnitMutable(unitIdx)
	for i := uint32(0); i < 4096; i++ {
		u[inUnit+i] = 0xFF
	}
	s.norErases++
}

func (s *SimDevice) programPageLocked(off uint32, data []byte) (uint32, bool) {
	unitIdx := off / s.model.NORUnitSize
	inUnit := off % s.model.NORUnitSize
	u := s.ensureUnitMutable(unitIdx)
	// Real NOR program semantics: bits can only transition 1 -> 0 (bitwise AND).
	for i, b := range data {
		u[inUnit+uint32(i)] &= b
	}
	s.norPrograms++
	actual := u[inUnit : inUnit+uint32(len(data))]
	for i, b := range data {
		if actual[i] != b {
			return crc32.ChecksumIEEE(actual), false
		}
	}
	return crc32.ChecksumIEEE(actual), true
}

func (s *SimDevice) readNORRange(off, length uint32) []byte {
	out := make([]byte, length)
	scratch := make([]byte, s.model.NORUnitSize)
	var done uint32
	for done < length {
		cur := off + done
		unitIdx := cur / s.model.NORUnitSize
		inUnit := cur % s.model.NORUnitSize
		take := s.model.NORUnitSize - inUnit
		if take > length-done {
			take = length - done
		}
		u := s.getUnitReadOnly(unitIdx, scratch)
		copy(out[done:done+take], u[inUnit:inUnit+take])
		done += take
	}
	return out
}

func (s *SimDevice) hashNORRange(off, length uint32) (uint32, [32]byte) {
	crcH := crc32.NewIEEE()
	shaH := sha256.New()
	scratch := make([]byte, s.model.NORUnitSize)
	var done uint32
	for done < length {
		cur := off + done
		unitIdx := cur / s.model.NORUnitSize
		inUnit := cur % s.model.NORUnitSize
		take := s.model.NORUnitSize - inUnit
		if take > length-done {
			take = length - done
		}
		u := s.getUnitReadOnly(unitIdx, scratch)
		sl := u[inUnit : inUnit+take]
		_, _ = crcH.Write(sl)
		_, _ = shaH.Write(sl)
		done += take
	}
	var shaOut [32]byte
	copy(shaOut[:], shaH.Sum(nil))
	return crcH.Sum32(), shaOut
}

func (s *SimDevice) readNANDPhys(phys uint32) []byte {
	page := make([]byte, sappimg.NANDPageSize+sappimg.NANDOOBSize)
	for i := range page {
		page[i] = 0xFF
	}
	mainBuf := page[:sappimg.NANDPageSize]
	oobBuf := page[sappimg.NANDPageSize:]

	switch {
	case phys == 0:
		// ANAND superblock at block 0 page 0.
		copy(mainBuf[0:32], simAnandSig)
		binary.LittleEndian.PutUint16(mainBuf[0xD0:0xD2], 0x000C) // root map block 12
		oobBuf[0] = 0xFF
		oobBuf[1] = 8
	case phys >= 0x301 && phys <= 0x36C:
		// Root map pages (+1..+108 inside block 0x000C = page 0x300).
		oobBuf[0] = 0xFF
		oobBuf[1] = 4
		mapPageIdx := phys - 0x301
		baseLPN := mapPageIdx * 512
		for i := uint32(0); i < 512; i++ {
			lpn := baseLPN + i
			val := uint32(0xFFFFFFFF)
			if lpn < s.mappedLPNs {
				val = simDataBasePhys + lpn
			}
			binary.LittleEndian.PutUint32(mainBuf[i*4:i*4+4], val)
		}
	case phys >= simDataBasePhys && phys < simDataBasePhys+s.mappedLPNs:
		lpn := phys - simDataBasePhys
		copy(mainBuf, s.readNANDLogical(lpn))
		oobBuf[0] = 0xFF
		oobBuf[1] = 1
		binary.LittleEndian.PutUint32(oobBuf[4:8], lpn)
	default:
		// Deterministic erased/patterned physical page.
		oobBuf[0] = 0xFF
		binary.LittleEndian.PutUint32(mainBuf[0:4], phys)
	}
	return page
}

func (s *SimDevice) readNANDLogical(lpn uint32) []byte {
	buf := make([]byte, sappimg.NANDPageSize)
	if lpn >= s.mappedLPNs {
		for i := range buf {
			buf[i] = 0xFF
		}
		return buf
	}
	if lpn == 0 {
		copy(buf[0:4], "NISI")
		binary.LittleEndian.PutUint32(buf[4:8], 0x00010000)
		copy(buf[16:32], "nknopen-sim-li\x00")
		return buf
	}
	binary.LittleEndian.PutUint32(buf[0:4], 0x4C504E00|(lpn&0xFF))
	binary.LittleEndian.PutUint32(buf[4:8], lpn)
	for i := 8; i < len(buf); i++ {
		buf[i] = byte((uint32(i) + lpn*17) & 0xFF)
	}
	return buf
}

func (s *SimDevice) readSimMem(addr uint64, length uint32) ([]byte, bool) {
	// 1) SNOR XIP window: 0x40000000 .. 0x48000000.
	if addr >= simSnorXIPBase && addr+uint64(length) <= simSnorXIPBase+uint64(s.model.NORSize) {
		return s.readNORRange(uint32(addr-simSnorXIPBase), length), false
	}
	// 2) Payload RAM window: LoadAddr .. LoadAddr + 1 MiB.
	if addr >= s.model.LoadAddr && addr+uint64(length) <= s.model.LoadAddr+simPayloadRAMSize {
		hdr, _ := sappimg.PackSAPP(s.model.Name, []byte{0x1F, 0x20, 0x03, 0xD5})
		out := make([]byte, length)
		baseOff := addr - s.model.LoadAddr
		for i := uint32(0); i < length; i++ {
			off := baseOff + uint64(i)
			if off < uint64(len(hdr)) {
				out[i] = hdr[off]
			} else {
				out[i] = byte(off & 0xFF)
			}
		}
		return out, false
	}
	// 3) Main DRAM & DISP window: 0x0a00000000..0x0a40000000 or 0x15480000..0x15494000.
	if (addr >= simDramBase && addr+uint64(length) <= simDramBase+simDramSize) ||
		(addr >= 0x15480000 && addr+uint64(length) <= 0x15494000) {
		out := make([]byte, length)
		for off := uint32(0); off < length; off += 4 {
			if v, ok := s.simMem32[addr+uint64(off)]; ok {
				binary.LittleEndian.PutUint32(out[off:off+4], v)
			} else {
				for b := uint32(0); b < 4; b++ {
					out[off+b] = byte((addr + uint64(off+b)) & 0xFF)
				}
			}
		}
		return out, false
	}
	// Unmapped address -> EL3 fault trapped!
	return nil, true
}
