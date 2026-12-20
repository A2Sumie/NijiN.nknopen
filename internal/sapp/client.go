// Package sapp implements the host-side NKNS v1 client, including validated
// EG flashing with pre/post boot+tail CRC verification and atomic NOR/NAND
// full backup support.
package sapp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"nknopen/internal/sappimg"
)

// HelloInfo is the decoded response to HELLO (0x0001).
type HelloInfo struct {
	ModelDisc  uint8
	ModelName  string
	QualLevel  uint8 // 0=sim, 1=qemu, 2=hw
	CapsLo     uint16
	CapsHi     uint32
	NORSize    uint32
	NORUnit    uint32
	NORBootEnd uint32
	NOREGEnd   uint32
	NANDBlocks uint32
	NANDPPB    uint32
	BuildTag   string
}

// QualLabel returns a human-readable qualification level name.
func (h HelloInfo) QualLabel() string {
	switch h.QualLevel {
	case 0:
		return "sim"
	case 1:
		return "qemu"
	case 2:
		return "hw"
	default:
		return fmt.Sprintf("unknown(%d)", h.QualLevel)
	}
}

// StatusInfo is the decoded response to STATUS (0x0002).
type StatusInfo struct {
	LastErr     uint32
	BootCRC32   uint32
	NORErases   uint32
	NORPrograms uint32
	CardReady   bool
	NANDReady   bool
}

// HashResult holds a CRC-32 and SHA-256 digest returned by NOR_HASH or NorPull.
type HashResult struct {
	CRC32  uint32
	SHA256 [32]byte
}

// SHA256Hex returns lowercase hex SHA-256.
func (h HashResult) SHA256Hex() string {
	return hex.EncodeToString(h.SHA256[:])
}

// ProgramResult is the decoded response to NOR_PROGRAM_PAGE (0x0013).
type ProgramResult struct {
	Offset        uint32
	WrittenLen    uint32
	ReadbackCRC32 uint32
}

// BootVerifyInfo is the decoded response to NOR_VERIFY_BOOT (0x0014).
type BootVerifyInfo struct {
	BootCRC32  uint32
	BootSHA256 [32]byte
	TailCRC32  uint32
}

// BootSHA256Hex returns lowercase hex BootFW SHA-256.
func (b BootVerifyInfo) BootSHA256Hex() string {
	return hex.EncodeToString(b.BootSHA256[:])
}

// FlashEGResult summarizes a completed, verified EG flash sequence.
type FlashEGResult struct {
	Model         string
	UnitsWritten  uint32
	BytesWritten  uint32
	BootCRCBefore uint32
	BootCRCAfter  uint32
	TailCRCBefore uint32
	TailCRCAfter  uint32
	PayloadSHA256 [32]byte
}

// NandInfoResult is the decoded response to NAND_INFO (0x0020).
type NandInfoResult struct {
	Mounted      bool
	TotalBlocks  uint32
	LogicalPages uint32
	MappedPages  uint32
	SBSeq        uint64
	NISIMagic    string
}

// CardInfoResult is the decoded response to CARD_INFO (0x0040).
type CardInfoResult struct {
	Ready       bool
	PartLBA     uint32
	PartSectors uint32
	FSType      uint8 // 0=none, 1=FAT32, 2=exFAT
}

// FSTypeName returns a readable filesystem name for CARD_INFO.
func (c CardInfoResult) FSTypeName() string {
	switch c.FSType {
	case 1:
		return "FAT32"
	case 2:
		return "exFAT"
	default:
		return "none"
	}
}

// CardRecoveryResult is the decoded response to CARD_RUN_RECOVERY (0x0041).
type CardRecoveryResult struct {
	Status        uint32
	UnitsWritten  uint32
	BootCRCBefore uint32
	BootCRCAfter  uint32
	EGSHA256      [32]byte
}

// CardBackupResult is the decoded response to CARD_BACKUP (0x0042).
type CardBackupResult struct {
	Status        uint32
	ScopeDone     uint32
	NORBytes      uint32
	NORCRC32      uint32
	NANDPhysPages uint32
	NANDPhysCRC32 uint32
	NANDLogPages  uint32
	NANDLogCRC32  uint32
	BootCRC32     uint32
	TailCRC32     uint32
}

// PullResult summarizes an atomic NOR or NAND dump written to disk.
type PullResult struct {
	Path   string
	Bytes  uint64
	Pages  uint32
	CRC32  uint32
	SHA256 [32]byte
}

// SHA256Hex returns lowercase hex SHA-256.
func (p PullResult) SHA256Hex() string {
	return hex.EncodeToString(p.SHA256[:])
}

// BackupOptions configures BackupAll bounds and progress callbacks.
type BackupOptions struct {
	NORBytes         uint32 // 0 = full Hello().NORSize
	NANDPhysPages    uint32 // 0 = full Hello().NANDBlocks * Hello().NANDPPB
	NANDLogicalPages uint32 // 0 = NandInfo().MappedPages (fallback LogicalPages)
	SkipNOR          bool
	SkipNANDPhys     bool
	SkipNANDLogical  bool
	Progress         func(stage string, done, total uint32)
}

// BackupFileEntry describes one dumped image recorded in backup_manifest.json.
type BackupFileEntry struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Start  uint32 `json:"start"`
	Count  uint32 `json:"count"`
	Bytes  uint64 `json:"bytes"`
	CRC32  string `json:"crc32"`
	SHA256 string `json:"sha256"`
}

// BackupManifest is persisted as backup_manifest.json by BackupAll.
type BackupManifest struct {
	SchemaVersion    int               `json:"schema_version"`
	CreatedAt        string            `json:"created_at"`
	Model            string            `json:"model"`
	ModelDisc        uint8             `json:"model_disc"`
	QualLevel        uint8             `json:"qual_level"`
	QualLabel        string            `json:"qual_label"`
	BuildTag         string            `json:"build_tag"`
	NORSize          uint32            `json:"nor_size"`
	NORUnit          uint32            `json:"nor_unit"`
	NORBootEnd       uint32            `json:"nor_boot_end"`
	NOREGEnd         uint32            `json:"nor_eg_end"`
	BootCRC32        string            `json:"boot_crc32"`
	BootSHA256       string            `json:"boot_sha256"`
	TailCRC32        string            `json:"tail_crc32"`
	LastErr          uint32            `json:"last_err"`
	NANDMounted      bool              `json:"nand_mounted"`
	NANDTotalBlocks  uint32            `json:"nand_total_blocks"`
	NANDPPB          uint32            `json:"nand_ppb"`
	NANDLogicalPages uint32            `json:"nand_logical_pages"`
	NANDMappedPages  uint32            `json:"nand_mapped_pages"`
	NANDSBSeq        uint64            `json:"nand_sb_seq"`
	NANDNISIMagic    string            `json:"nand_nisi_magic"`
	Files            []BackupFileEntry `json:"files"`
}

// Client is a synchronous NKNS v1 RPC client over any reliable byte stream.
type Client struct {
	mu      sync.Mutex
	rw      io.ReadWriter
	closer  io.Closer
	seq     uint32
	hasCaps bool
	capsLo  uint16
}

// NewClient wraps an io.ReadWriteCloser as an NKNS v1 client.
func NewClient(rwc io.ReadWriteCloser) *Client {
	return &Client{rw: rwc, closer: rwc}
}

// NewClientRW wraps a non-closing io.ReadWriter as an NKNS v1 client.
func NewClientRW(rw io.ReadWriter) *Client {
	return &Client{rw: rw}
}

// Close closes the underlying transport if it implements io.Closer.
func (c *Client) Close() error {
	if c.closer != nil {
		return c.closer.Close()
	}
	return nil
}

type serialControl interface {
	SetReadTimeout(d time.Duration)
	FlushInput()
}

func (c *Client) call(op uint16, reqPayload []byte) ([]byte, error) {
	return c.callWithTimeout(op, reqPayload, 0, false)
}

func (c *Client) callReadRetry(op uint16, reqPayload []byte, timeout time.Duration) ([]byte, error) {
	return c.callWithTimeout(op, reqPayload, timeout, true)
}

func (c *Client) callWithTimeout(op uint16, reqPayload []byte, timeout time.Duration, retry bool) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	sc, hasSC := c.rw.(serialControl)
	if hasSC {
		sc.SetReadTimeout(timeout)
		defer sc.SetReadTimeout(0)
	}

	attempts := 1
	if retry && hasSC {
		attempts = 4
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			time.Sleep(50 * time.Millisecond)
			sc.FlushInput()
		}
		c.seq++
		seq := c.seq
		req := Frame{
			Version: ProtoVersion,
			Flags:   0,
			Opcode:  op,
			Seq:     seq,
			Payload: reqPayload,
		}
		if err := WriteFrame(c.rw, req); err != nil {
			lastErr = err
			continue
		}
		resp, err := ReadFrame(c.rw)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.Flags&FlagResp == 0 {
			lastErr = ErrNotResponse
			continue
		}
		if resp.Seq != seq {
			lastErr = fmt.Errorf("%w: got %d want %d", ErrSeqMismatch, resp.Seq, seq)
			continue
		}
		if resp.Opcode != op {
			lastErr = fmt.Errorf("%w: got 0x%04x want 0x%04x", ErrOpcodeMismatch, resp.Opcode, op)
			continue
		}
		if resp.Flags&FlagErr != 0 {
			return nil, DecodeErrorPayload(resp.Payload)
		}
		return resp.Payload, nil
	}
	return nil, lastErr
}

// Hello executes HELLO (0x0001) and returns target identity and flash geometry.
func (c *Client) Hello() (HelloInfo, error) {
	pay, err := c.call(OpHello, nil)
	if err != nil {
		return HelloInfo{}, err
	}
	if len(pay) != 64 {
		return HelloInfo{}, fmt.Errorf("sapp: HELLO payload %d bytes want 64", len(pay))
	}
	disc := pay[0]
	modelName := fmt.Sprintf("UNKNOWN(0x%02x)", disc)
	if m, ok := sappimg.ModelByDisc(disc); ok {
		modelName = m.Name
	}
	tag := strings.TrimRight(string(pay[32:64]), "\x00")
	capsLo := binary.LittleEndian.Uint16(pay[2:4])
	c.mu.Lock()
	c.hasCaps = true
	c.capsLo = capsLo
	c.mu.Unlock()
	return HelloInfo{
		ModelDisc:  disc,
		ModelName:  modelName,
		QualLevel:  pay[1],
		CapsLo:     capsLo,
		CapsHi:     binary.LittleEndian.Uint32(pay[4:8]),
		NORSize:    binary.LittleEndian.Uint32(pay[8:12]),
		NORUnit:    binary.LittleEndian.Uint32(pay[12:16]),
		NORBootEnd: binary.LittleEndian.Uint32(pay[16:20]),
		NOREGEnd:   binary.LittleEndian.Uint32(pay[20:24]),
		NANDBlocks: binary.LittleEndian.Uint32(pay[24:28]),
		NANDPPB:    binary.LittleEndian.Uint32(pay[28:32]),
		BuildTag:   tag,
	}, nil
}

// Status executes STATUS (0x0002).
func (c *Client) Status() (StatusInfo, error) {
	pay, err := c.call(OpStatus, nil)
	if err != nil {
		return StatusInfo{}, err
	}
	if len(pay) != 24 {
		return StatusInfo{}, fmt.Errorf("sapp: STATUS payload %d bytes want 24", len(pay))
	}
	return StatusInfo{
		LastErr:     binary.LittleEndian.Uint32(pay[0:4]),
		BootCRC32:   binary.LittleEndian.Uint32(pay[4:8]),
		NORErases:   binary.LittleEndian.Uint32(pay[8:12]),
		NORPrograms: binary.LittleEndian.Uint32(pay[12:16]),
		CardReady:   binary.LittleEndian.Uint32(pay[16:20]) != 0,
		NANDReady:   binary.LittleEndian.Uint32(pay[20:24]) != 0,
	}, nil
}

func (c *Client) supportsFastBulk() bool {
	c.mu.Lock()
	has := c.hasCaps
	caps := c.capsLo
	c.mu.Unlock()
	if !has {
		if h, err := c.Hello(); err == nil {
			caps = h.CapsLo
		}
	}
	return (caps & CapFastBulk) != 0
}

func (c *Client) maxNorChunk() uint32 {
	c.mu.Lock()
	fast := c.hasCaps && (c.capsLo&CapFastBulk) != 0
	c.mu.Unlock()
	if fast {
		return MaxNorReadFastLen
	}
	return MaxNorReadLen
}

// NorRead reads length bytes starting at NOR offset off, automatically chunking
// into <= 65536B (or <= 4096B on legacy targets) NOR_READ (0x0010) RPCs.
func (c *Client) NorRead(off, length uint32) ([]byte, error) {
	if length == 0 {
		return nil, fmt.Errorf("sapp: NorRead length must be > 0")
	}
	maxChunk := c.maxNorChunk()
	out := make([]byte, 0, length)
	var done uint32
	for done < length {
		chunk := length - done
		if chunk > maxChunk {
			chunk = maxChunk
		}
		var req [8]byte
		binary.LittleEndian.PutUint32(req[0:4], off+done)
		binary.LittleEndian.PutUint32(req[4:8], chunk)
		pay, err := c.callReadRetry(OpNorRead, req[:], 8*time.Second)
		if err != nil {
			return nil, err
		}
		if uint32(len(pay)) != chunk {
			return nil, fmt.Errorf("sapp: NOR_READ returned %d bytes want %d", len(pay), chunk)
		}
		out = append(out, pay...)
		done += chunk
	}
	return out, nil
}

// NorCRC32 executes fast target-side NOR_CRC32 (0x0015) over [off, off+length).
func (c *Client) NorCRC32(off, length uint32) (uint32, error) {
	var req [8]byte
	binary.LittleEndian.PutUint32(req[0:4], off)
	binary.LittleEndian.PutUint32(req[4:8], length)
	pay, err := c.call(OpNorCRC32, req[:])
	if err != nil {
		return 0, err
	}
	if len(pay) != 4 {
		return 0, fmt.Errorf("sapp: NOR_CRC32 payload %d bytes want 4", len(pay))
	}
	return binary.LittleEndian.Uint32(pay[0:4]), nil
}

// NorHash executes NOR_HASH (0x0011) over [off, off+length).
func (c *Client) NorHash(off, length uint32) (HashResult, error) {
	var req [8]byte
	binary.LittleEndian.PutUint32(req[0:4], off)
	binary.LittleEndian.PutUint32(req[4:8], length)
	pay, err := c.call(OpNorHash, req[:])
	if err != nil {
		return HashResult{}, err
	}
	if len(pay) != 36 {
		return HashResult{}, fmt.Errorf("sapp: NOR_HASH payload %d bytes want 36", len(pay))
	}
	var res HashResult
	res.CRC32 = binary.LittleEndian.Uint32(pay[0:4])
	copy(res.SHA256[:], pay[4:36])
	return res, nil
}

// NorEraseUnit executes NOR_ERASE_UNIT (0x0012).
func (c *Client) NorEraseUnit(unitIdx, liveUnitCRC32, flags uint32) error {
	var req [12]byte
	binary.LittleEndian.PutUint32(req[0:4], unitIdx)
	binary.LittleEndian.PutUint32(req[4:8], liveUnitCRC32)
	binary.LittleEndian.PutUint32(req[8:12], flags)
	pay, err := c.call(OpNorEraseUnit, req[:])
	if err != nil {
		return err
	}
	if len(pay) != 8 {
		return fmt.Errorf("sapp: NOR_ERASE_UNIT payload %d bytes want 8", len(pay))
	}
	if binary.LittleEndian.Uint32(pay[0:4]) != unitIdx || binary.LittleEndian.Uint32(pay[4:8]) != 1 {
		return fmt.Errorf("sapp: NOR_ERASE_UNIT unexpected response unit=%d ok=%d",
			binary.LittleEndian.Uint32(pay[0:4]), binary.LittleEndian.Uint32(pay[4:8]))
	}
	return nil
}

// NorErase4K executes NOR_ERASE_4K (0x0016) on a 4 KiB-aligned SNOR subsector
// using STIG 0x210B0001 with mandatory live CRC-32 match and BootFW/Tail guards.
func (c *Client) NorErase4K(off, liveCRC32, flags uint32) error {
	if off%4096 != 0 {
		return fmt.Errorf("sapp: NOR_ERASE_4K offset 0x%x not 4 KiB aligned", off)
	}
	var req [12]byte
	binary.LittleEndian.PutUint32(req[0:4], off)
	binary.LittleEndian.PutUint32(req[4:8], liveCRC32)
	binary.LittleEndian.PutUint32(req[8:12], flags)
	pay, err := c.call(OpNorErase4K, req[:])
	if err != nil {
		return err
	}
	if len(pay) != 8 {
		return fmt.Errorf("sapp: NOR_ERASE_4K payload %d bytes want 8", len(pay))
	}
	if binary.LittleEndian.Uint32(pay[0:4]) != off || binary.LittleEndian.Uint32(pay[4:8]) != 1 {
		return fmt.Errorf("sapp: NOR_ERASE_4K unexpected response off=0x%x ok=%d",
			binary.LittleEndian.Uint32(pay[0:4]), binary.LittleEndian.Uint32(pay[4:8]))
	}
	return nil
}

// NorProgramPage executes NOR_PROGRAM_PAGE (0x0013) within a single 256B page.
func (c *Client) NorProgramPage(off, flags uint32, data []byte) (ProgramResult, error) {
	if len(data) == 0 || len(data) > MaxNorPageLen {
		return ProgramResult{}, fmt.Errorf("sapp: NOR_PROGRAM_PAGE length %d out of range [1..%d]", len(data), MaxNorPageLen)
	}
	if off%4 != 0 || (off%MaxNorPageLen)+uint32(len(data)) > MaxNorPageLen {
		return ProgramResult{}, fmt.Errorf("sapp: NOR_PROGRAM_PAGE off=0x%x len=%d violates alignment/page boundary", off, len(data))
	}
	req := make([]byte, 8+len(data))
	binary.LittleEndian.PutUint32(req[0:4], off)
	binary.LittleEndian.PutUint32(req[4:8], flags)
	copy(req[8:], data)
	pay, err := c.call(OpNorProgramPage, req)
	if err != nil {
		return ProgramResult{}, err
	}
	if len(pay) != 12 {
		return ProgramResult{}, fmt.Errorf("sapp: NOR_PROGRAM_PAGE payload %d bytes want 12", len(pay))
	}
	return ProgramResult{
		Offset:        binary.LittleEndian.Uint32(pay[0:4]),
		WrittenLen:    binary.LittleEndian.Uint32(pay[4:8]),
		ReadbackCRC32: binary.LittleEndian.Uint32(pay[8:12]),
	}, nil
}

// NorVerifyBoot executes NOR_VERIFY_BOOT (0x0014).
func (c *Client) NorVerifyBoot() (BootVerifyInfo, error) {
	pay, err := c.call(OpNorVerifyBoot, nil)
	if err != nil {
		return BootVerifyInfo{}, err
	}
	if len(pay) != 40 {
		return BootVerifyInfo{}, fmt.Errorf("sapp: NOR_VERIFY_BOOT payload %d bytes want 40", len(pay))
	}
	var out BootVerifyInfo
	out.BootCRC32 = binary.LittleEndian.Uint32(pay[0:4])
	copy(out.BootSHA256[:], pay[4:36])
	out.TailCRC32 = binary.LittleEndian.Uint32(pay[36:40])
	return out, nil
}

// NorPull dumps NOR [off, off+length) atomically to outPath and verifies both
// CRC-32 and SHA-256 against the target's NOR_HASH.
func (c *Client) NorPull(off, length uint32, outPath string, progress func(done, total uint32)) (HashResult, error) {
	return c.NorPullCtx(context.Background(), off, length, outPath, progress)
}

// NorPullCtx is the context-aware form of NorPull.
func (c *Client) NorPullCtx(ctx context.Context, off, length uint32, outPath string, progress func(done, total uint32)) (HashResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if length == 0 {
		return HashResult{}, fmt.Errorf("sapp: NorPull length must be > 0")
	}

	fastBulk := c.supportsFastBulk()
	maxChunk := uint32(MaxNorReadLen)
	if fastBulk {
		maxChunk = MaxNorReadFastLen
	}

	var localHash HashResult
	err := writeAtomicFile(outPath, func(w io.Writer) error {
		crcH := crc32.NewIEEE()
		shaH := sha256.New()
		mw := io.MultiWriter(w, crcH, shaH)

		var done uint32
		for done < length {
			if err := ctx.Err(); err != nil {
				return err
			}
			chunk := length - done
			if chunk > maxChunk {
				chunk = maxChunk
			}
			buf, err := c.NorRead(off+done, chunk)
			if err != nil {
				return err
			}
			if _, err := mw.Write(buf); err != nil {
				return err
			}
			done += chunk
			if progress != nil {
				progress(done, length)
			}
		}

		localHash.CRC32 = crcH.Sum32()
		copy(localHash.SHA256[:], shaH.Sum(nil))

		// For large dumps (>2 MiB) on CapFastBulk targets, verify end-to-end
		// target hardware CRC-32 (every 64 KiB frame also verified its wire CRC-32).
		if fastBulk && length > 2*1024*1024 {
			remoteCRC, err := c.NorCRC32(off, length)
			if err != nil {
				return err
			}
			if remoteCRC != localHash.CRC32 {
				return fmt.Errorf("%w: NOR pull CRC32 mismatch local=0x%08x != target=0x%08x",
					ErrVerifyFailed, localHash.CRC32, remoteCRC)
			}
			return nil
		}

		remoteHash, err := c.NorHash(off, length)
		if err != nil {
			return err
		}
		if remoteHash.CRC32 != localHash.CRC32 || remoteHash.SHA256 != localHash.SHA256 {
			return fmt.Errorf("%w: NOR pull mismatch local(crc=0x%08x sha=%s) != target(crc=0x%08x sha=%s)",
				ErrVerifyFailed, localHash.CRC32, localHash.SHA256Hex(), remoteHash.CRC32, remoteHash.SHA256Hex())
		}
		return nil
	})
	if err != nil {
		return HashResult{}, err
	}
	return localHash, nil
}

// FlashEG pre-validates an unpacked EG image, records baseline boot+tail CRCs,
// erases + programs + readback-verifies NOR units starting at 0x160000, and
// asserts bit-exact boot+tail integrity after completion.
func (c *Client) FlashEG(modelName string, rawImage []byte, progress func(unitDone, unitTotal int)) (FlashEGResult, error) {
	hello, err := c.Hello()
	if err != nil {
		return FlashEGResult{}, err
	}
	targetModel, ok := sappimg.ModelByDisc(hello.ModelDisc)
	if !ok {
		return FlashEGResult{}, fmt.Errorf("sapp: target reports unknown model discriminator 0x%02x", hello.ModelDisc)
	}
	if modelName != "" {
		wantModel, ok := sappimg.ModelByName(modelName)
		if !ok {
			return FlashEGResult{}, fmt.Errorf("%w: %q", sappimg.ErrUnknownModel, modelName)
		}
		if wantModel.Disc != targetModel.Disc {
			return FlashEGResult{}, fmt.Errorf("sapp: model mismatch requested %s (0x%02x) != target %s (0x%02x)",
				wantModel.Name, wantModel.Disc, targetModel.Name, targetModel.Disc)
		}
	}

	imgInfo, err := sappimg.ValidateEG(targetModel.Name, rawImage)
	if err != nil {
		return FlashEGResult{}, err
	}
	payload := rawImage[:imgInfo.PayloadSize]

	unitSize := hello.NORUnit
	if unitSize == 0 || hello.NORBootEnd%unitSize != 0 || hello.NOREGEnd%unitSize != 0 {
		return FlashEGResult{}, fmt.Errorf("sapp: invalid target NOR geometry unit=0x%x boot_end=0x%x eg_end=0x%x",
			hello.NORUnit, hello.NORBootEnd, hello.NOREGEnd)
	}
	egWindow := hello.NOREGEnd - hello.NORBootEnd
	if uint32(len(payload)) > egWindow {
		return FlashEGResult{}, fmt.Errorf("%w: payload %d > target EG window %d", sappimg.ErrImageExceedsSpace, len(payload), egWindow)
	}

	// Step 1: baseline boot + tail integrity snapshot.
	baseline, err := c.NorVerifyBoot()
	if err != nil {
		return FlashEGResult{}, fmt.Errorf("sapp: pre-flash NOR_VERIFY_BOOT failed: %w", err)
	}

	startUnit := hello.NORBootEnd / unitSize
	numUnits := (uint32(len(payload)) + unitSize - 1) / unitSize
	unitBuf := make([]byte, unitSize)

	// Step 2: erase + program + readback verify each writable EG unit.
	for i := uint32(0); i < numUnits; i++ {
		unitIdx := startUnit + i
		if !targetModel.IsWritableEGUnit(unitIdx) {
			return FlashEGResult{}, fmt.Errorf("sapp: safety abort — unit %d outside writable EG window", unitIdx)
		}
		unitOff := unitIdx * unitSize

		for k := range unitBuf {
			unitBuf[k] = 0xFF
		}
		srcStart := i * unitSize
		srcEnd := srcStart + unitSize
		if srcEnd > uint32(len(payload)) {
			srcEnd = uint32(len(payload))
		}
		copy(unitBuf, payload[srcStart:srcEnd])

		liveHash, err := c.NorHash(unitOff, unitSize)
		if err != nil {
			return FlashEGResult{}, fmt.Errorf("sapp: NOR_HASH unit %d: %w", unitIdx, err)
		}
		if err := c.NorEraseUnit(unitIdx, liveHash.CRC32, 0); err != nil {
			return FlashEGResult{}, fmt.Errorf("sapp: NOR_ERASE_UNIT %d: %w", unitIdx, err)
		}

		for pOff := uint32(0); pOff < unitSize; pOff += MaxNorPageLen {
			page := unitBuf[pOff : pOff+MaxNorPageLen]
			if isAllFF(page) {
				continue
			}
			progRes, err := c.NorProgramPage(unitOff+pOff, 0, page)
			if err != nil {
				return FlashEGResult{}, fmt.Errorf("sapp: NOR_PROGRAM_PAGE 0x%x: %w", unitOff+pOff, err)
			}
			wantCRC := crc32.ChecksumIEEE(page)
			if progRes.WrittenLen != uint32(len(page)) || progRes.ReadbackCRC32 != wantCRC {
				return FlashEGResult{}, fmt.Errorf("%w: page 0x%x readback crc 0x%08x != want 0x%08x",
					ErrVerifyFailed, unitOff+pOff, progRes.ReadbackCRC32, wantCRC)
			}
		}

		// Whole-unit readback hash check.
		gotUnitHash, err := c.NorHash(unitOff, unitSize)
		if err != nil {
			return FlashEGResult{}, fmt.Errorf("sapp: post-program NOR_HASH unit %d: %w", unitIdx, err)
		}
		wantUnitCRC := crc32.ChecksumIEEE(unitBuf)
		wantUnitSHA := sha256.Sum256(unitBuf)
		if gotUnitHash.CRC32 != wantUnitCRC || gotUnitHash.SHA256 != wantUnitSHA {
			return FlashEGResult{}, fmt.Errorf("%w: unit %d post-program hash mismatch", ErrVerifyFailed, unitIdx)
		}

		if progress != nil {
			progress(int(i+1), int(numUnits))
		}
	}

	// Step 3: post-flash boot + tail integrity sweep.
	after, err := c.NorVerifyBoot()
	if err != nil {
		return FlashEGResult{}, fmt.Errorf("sapp: post-flash NOR_VERIFY_BOOT failed: %w", err)
	}
	if after.BootCRC32 != baseline.BootCRC32 || after.BootSHA256 != baseline.BootSHA256 || after.TailCRC32 != baseline.TailCRC32 {
		return FlashEGResult{}, fmt.Errorf("%w: boot/tail integrity drift! boot(0x%08x->0x%08x) tail(0x%08x->0x%08x)",
			ErrVerifyFailed, baseline.BootCRC32, after.BootCRC32, baseline.TailCRC32, after.TailCRC32)
	}

	return FlashEGResult{
		Model:         targetModel.Name,
		UnitsWritten:  numUnits,
		BytesWritten:  uint32(len(payload)),
		BootCRCBefore: baseline.BootCRC32,
		BootCRCAfter:  after.BootCRC32,
		TailCRCBefore: baseline.TailCRC32,
		TailCRCAfter:  after.TailCRC32,
		PayloadSHA256: imgInfo.PayloadSHA256,
	}, nil
}

// Z 8 v3.12 surgical 8 KiB Cave #0 ml_stub + single-word hook layout.
const (
	Z8StubCanaryOff   uint32 = 0x001C0000 // 128 KiB all-zero block inside Cave #0
	Z8StubCave0Off    uint32 = 0x00196000 // 4 KiB ml_stub subsector
	Z8StubHookSecOff  uint32 = 0x00D6A000 // 4 KiB subsector containing 0x00D6AFB8
	Z8StubHookInSec   uint32 = 0x00000FB8
	Z8StubStockOpcode uint32 = 0x97D06B72 // bl 0x40185d80
	Z8StubPatchOpcode uint32 = 0x97D0AC12 // bl 0x40196000
	Z8Subsector4K     uint32 = 4096
)

// StubOpResult summarizes a canary-gated surgical 8 KiB Z 8 ml_stub install or uninstall.
type StubOpResult struct {
	Model          string
	Action         string // "install" or "uninstall"
	StubBytes      uint32
	HookBefore     uint32
	HookAfter      uint32
	CanaryPassed   bool
	SubsectorsDone uint32
	BootCRCBefore  uint32
	BootCRCAfter   uint32
	TailCRCBefore  uint32
	TailCRCAfter   uint32
}

func isAllByte(b []byte, want byte) bool {
	for _, v := range b {
		if v != want {
			return false
		}
	}
	return true
}

func (c *Client) program4KChecked(off uint32, data []byte) error {
	if len(data) != int(Z8Subsector4K) {
		return fmt.Errorf("sapp: program4KChecked requires %dB, got %dB", Z8Subsector4K, len(data))
	}
	for p := uint32(0); p < Z8Subsector4K; p += MaxNorPageLen {
		page := data[p : p+MaxNorPageLen]
		res, err := c.NorProgramPage(off+p, 0, page)
		if err != nil {
			return fmt.Errorf("NOR_PROGRAM_PAGE 0x%x: %w", off+p, err)
		}
		wantCRC := crc32.ChecksumIEEE(page)
		if res.WrittenLen != MaxNorPageLen || res.ReadbackCRC32 != wantCRC {
			return fmt.Errorf("%w: page 0x%x readback crc 0x%08x != want 0x%08x",
				ErrVerifyFailed, off+p, res.ReadbackCRC32, wantCRC)
		}
	}
	rb, err := c.NorRead(off, Z8Subsector4K)
	if err != nil {
		return err
	}
	if !bytes.Equal(rb, data) {
		return fmt.Errorf("%w: 4 KiB readback mismatch at 0x%x", ErrVerifyFailed, off)
	}
	return nil
}

func (c *Client) run4KCanarySelftest() error {
	pair, err := c.NorRead(Z8StubCanaryOff, Z8Subsector4K*2)
	if err != nil {
		return fmt.Errorf("canary pre-read: %w", err)
	}
	if !isAllByte(pair, 0x00) {
		return fmt.Errorf("sapp: canary region 0x%x..+8KiB is not all-0x00 (refusing non-stock target)", Z8StubCanaryOff)
	}
	zeroCRC := crc32.ChecksumIEEE(pair[:Z8Subsector4K])
	if err := c.NorErase4K(Z8StubCanaryOff, zeroCRC, 0); err != nil {
		return fmt.Errorf("canary 4K erase: %w", err)
	}
	afterPair, err := c.NorRead(Z8StubCanaryOff, Z8Subsector4K*2)
	if err != nil {
		return fmt.Errorf("canary post-erase read: %w", err)
	}
	if !isAllByte(afterPair[:Z8Subsector4K], 0xFF) {
		return fmt.Errorf("%w: canary 0x%x did not erase to 0xFF", ErrVerifyFailed, Z8StubCanaryOff)
	}
	if !isAllByte(afterPair[Z8Subsector4K:], 0x00) {
		return fmt.Errorf("%w: CRITICAL over-erase detected on canary neighbor 0x%x (aborting with zero stock code touched!)",
			ErrVerifyFailed, Z8StubCanaryOff+Z8Subsector4K)
	}

	pat := make([]byte, MaxNorPageLen)
	for i := range pat {
		pat[i] = byte(i ^ 0xA5)
	}
	pres, err := c.NorProgramPage(Z8StubCanaryOff, 0, pat)
	if err != nil {
		return fmt.Errorf("canary 256B program: %w", err)
	}
	if pres.ReadbackCRC32 != crc32.ChecksumIEEE(pat) {
		return fmt.Errorf("%w: canary 256B program readback mismatch", ErrVerifyFailed)
	}

	patSec, err := c.NorRead(Z8StubCanaryOff, Z8Subsector4K)
	if err != nil {
		return err
	}
	if err := c.NorErase4K(Z8StubCanaryOff, crc32.ChecksumIEEE(patSec), 0); err != nil {
		return fmt.Errorf("canary cleanup erase: %w", err)
	}
	zeros := make([]byte, Z8Subsector4K)
	if err := c.program4KChecked(Z8StubCanaryOff, zeros); err != nil {
		return fmt.Errorf("canary restore zeros: %w", err)
	}
	return nil
}

func (c *Client) rewrite4KWithNeighborGuard(off uint32, newData []byte) error {
	prevBefore, err := c.NorHash(off-Z8Subsector4K, Z8Subsector4K)
	if err != nil {
		return err
	}
	nextBefore, err := c.NorHash(off+Z8Subsector4K, Z8Subsector4K)
	if err != nil {
		return err
	}
	liveBefore, err := c.NorHash(off, Z8Subsector4K)
	if err != nil {
		return err
	}
	if err := c.NorErase4K(off, liveBefore.CRC32, 0); err != nil {
		return err
	}
	if err := c.program4KChecked(off, newData); err != nil {
		return err
	}
	prevAfter, err := c.NorHash(off-Z8Subsector4K, Z8Subsector4K)
	if err != nil {
		return err
	}
	nextAfter, err := c.NorHash(off+Z8Subsector4K, Z8Subsector4K)
	if err != nil {
		return err
	}
	if prevAfter.CRC32 != prevBefore.CRC32 || nextAfter.CRC32 != nextBefore.CRC32 {
		return fmt.Errorf("%w: adjacent 4 KiB neighbor drift around 0x%x", ErrVerifyFailed, off)
	}
	return nil
}

// InstallModStub performs a canary-gated surgical 8 KiB install (or 4 KiB in-place
// upgrade) of Cave #0 ml_stub.bin onto a Nikon Z 8 (v3.12) target over NKNS v1.
func (c *Client) InstallModStub(stubBytes []byte, progress func(step string)) (StubOpResult, error) {
	if len(stubBytes) < 4 || len(stubBytes) > int(Z8Subsector4K) || len(stubBytes)%4 != 0 {
		return StubOpResult{}, fmt.Errorf("sapp: ml_stub.bin size %d invalid (want 4..4096, 4B aligned)", len(stubBytes))
	}
	hello, err := c.Hello()
	if err != nil {
		return StubOpResult{}, err
	}
	if hello.ModelDisc != 0x02 {
		return StubOpResult{}, fmt.Errorf("sapp: surgical ml_stub install only supports Z8 (disc=0x02), target is %s (0x%02x)",
			hello.ModelName, hello.ModelDisc)
	}
	if hello.CapsLo&CapNorErase4K == 0 {
		return StubOpResult{}, fmt.Errorf("sapp: target nknboot does not advertise CapNorErase4K (0x0800) — update SAPPLED.BIN")
	}

	baseline, err := c.NorVerifyBoot()
	if err != nil {
		return StubOpResult{}, fmt.Errorf("pre-install NOR_VERIFY_BOOT: %w", err)
	}

	hookSec, err := c.NorRead(Z8StubHookSecOff, Z8Subsector4K)
	if err != nil {
		return StubOpResult{}, fmt.Errorf("read hook subsector 0x%x: %w", Z8StubHookSecOff, err)
	}
	curHook := binary.LittleEndian.Uint32(hookSec[Z8StubHookInSec : Z8StubHookInSec+4])
	if curHook != Z8StubStockOpcode && curHook != Z8StubPatchOpcode {
		return StubOpResult{}, fmt.Errorf("sapp: target 0x%x opcode 0x%08x is neither stock Z8 v3.12 (0x%08x) nor patched (0x%08x)",
			Z8StubHookSecOff+Z8StubHookInSec, curHook, Z8StubStockOpcode, Z8StubPatchOpcode)
	}

	if progress != nil {
		progress("1/4 Running zero-risk 4 KiB canary self-test at 0x1C0000 (Cave #0)...")
	}
	if err := c.run4KCanarySelftest(); err != nil {
		return StubOpResult{}, err
	}

	if progress != nil {
		progress("2/4 Writing ml_stub.bin into Cave #0 (0x196000..0x196FFF) with neighbor guards...")
	}
	stub4K := make([]byte, Z8Subsector4K)
	copy(stub4K, stubBytes)
	if err := c.rewrite4KWithNeighborGuard(Z8StubCave0Off, stub4K); err != nil {
		return StubOpResult{}, fmt.Errorf("write Cave #0 0x%x: %w", Z8StubCave0Off, err)
	}
	subsectors := uint32(1)

	if curHook == Z8StubStockOpcode {
		if progress != nil {
			progress("3/4 Patching single BL word at 0xD6AFB8 (4 KiB RMW) with neighbor guards...")
		}
		binary.LittleEndian.PutUint32(hookSec[Z8StubHookInSec:Z8StubHookInSec+4], Z8StubPatchOpcode)
		if err := c.rewrite4KWithNeighborGuard(Z8StubHookSecOff, hookSec); err != nil {
			return StubOpResult{}, fmt.Errorf("patch hook 0x%x: %w", Z8StubHookSecOff, err)
		}
		subsectors++
	} else if progress != nil {
		progress("3/4 Hook at 0xD6AFB8 already active (in-place Cave #0 stub upgrade complete)")
	}

	if progress != nil {
		progress("4/4 Verifying BootFW & Calibration Tail integrity...")
	}
	after, err := c.NorVerifyBoot()
	if err != nil {
		return StubOpResult{}, fmt.Errorf("post-install NOR_VERIFY_BOOT: %w", err)
	}
	if after.BootCRC32 != baseline.BootCRC32 || after.BootSHA256 != baseline.BootSHA256 || after.TailCRC32 != baseline.TailCRC32 {
		return StubOpResult{}, fmt.Errorf("%w: boot/tail integrity drift", ErrVerifyFailed)
	}

	return StubOpResult{
		Model:          hello.ModelName,
		Action:         "install",
		StubBytes:      uint32(len(stubBytes)),
		HookBefore:     curHook,
		HookAfter:      Z8StubPatchOpcode,
		CanaryPassed:   true,
		SubsectorsDone: subsectors,
		BootCRCBefore:  baseline.BootCRC32,
		BootCRCAfter:   after.BootCRC32,
		TailCRCBefore:  baseline.TailCRC32,
		TailCRCAfter:   after.TailCRC32,
	}, nil
}

// UninstallModStub atomically restores 0xD6AFB8 back to stock Z 8 v3.12 FIRST,
// then zeroes Cave #0 (0x196000..0x196FFF) back to factory 0x00 bytes.
func (c *Client) UninstallModStub(progress func(step string)) (StubOpResult, error) {
	hello, err := c.Hello()
	if err != nil {
		return StubOpResult{}, err
	}
	if hello.ModelDisc != 0x02 {
		return StubOpResult{}, fmt.Errorf("sapp: surgical ml_stub uninstall only supports Z8 (disc=0x02), target is %s (0x%02x)",
			hello.ModelName, hello.ModelDisc)
	}
	if hello.CapsLo&CapNorErase4K == 0 {
		return StubOpResult{}, fmt.Errorf("sapp: target nknboot does not advertise CapNorErase4K (0x0800) — update SAPPLED.BIN")
	}

	baseline, err := c.NorVerifyBoot()
	if err != nil {
		return StubOpResult{}, fmt.Errorf("pre-uninstall NOR_VERIFY_BOOT: %w", err)
	}

	hookSec, err := c.NorRead(Z8StubHookSecOff, Z8Subsector4K)
	if err != nil {
		return StubOpResult{}, fmt.Errorf("read hook subsector 0x%x: %w", Z8StubHookSecOff, err)
	}
	curHook := binary.LittleEndian.Uint32(hookSec[Z8StubHookInSec : Z8StubHookInSec+4])
	if curHook != Z8StubStockOpcode && curHook != Z8StubPatchOpcode {
		return StubOpResult{}, fmt.Errorf("sapp: target 0x%x opcode 0x%08x is neither stock nor patched Z8 v3.12",
			Z8StubHookSecOff+Z8StubHookInSec, curHook)
	}

	if progress != nil {
		progress("1/4 Running zero-risk 4 KiB canary self-test at 0x1C0000 (Cave #0)...")
	}
	if err := c.run4KCanarySelftest(); err != nil {
		return StubOpResult{}, err
	}

	subsectors := uint32(0)
	if curHook == Z8StubPatchOpcode {
		if progress != nil {
			progress("2/4 Restoring stock BL word at 0xD6AFB8 FIRST (fail-safe order)...")
		}
		binary.LittleEndian.PutUint32(hookSec[Z8StubHookInSec:Z8StubHookInSec+4], Z8StubStockOpcode)
		if err := c.rewrite4KWithNeighborGuard(Z8StubHookSecOff, hookSec); err != nil {
			return StubOpResult{}, fmt.Errorf("restore hook 0x%x: %w", Z8StubHookSecOff, err)
		}
		subsectors++
	} else if progress != nil {
		progress("2/4 Hook at 0xD6AFB8 already stock (cleaning Cave #0)")
	}

	if progress != nil {
		progress("3/4 Zeroing Cave #0 (0x196000..0x196FFF) back to factory 0x00...")
	}
	zeros := make([]byte, Z8Subsector4K)
	if err := c.rewrite4KWithNeighborGuard(Z8StubCave0Off, zeros); err != nil {
		return StubOpResult{}, fmt.Errorf("zero Cave #0 0x%x: %w", Z8StubCave0Off, err)
	}
	subsectors++

	if progress != nil {
		progress("4/4 Verifying BootFW & Calibration Tail integrity...")
	}
	after, err := c.NorVerifyBoot()
	if err != nil {
		return StubOpResult{}, fmt.Errorf("post-uninstall NOR_VERIFY_BOOT: %w", err)
	}
	if after.BootCRC32 != baseline.BootCRC32 || after.BootSHA256 != baseline.BootSHA256 || after.TailCRC32 != baseline.TailCRC32 {
		return StubOpResult{}, fmt.Errorf("%w: boot/tail integrity drift", ErrVerifyFailed)
	}

	return StubOpResult{
		Model:          hello.ModelName,
		Action:         "uninstall",
		HookBefore:     curHook,
		HookAfter:      Z8StubStockOpcode,
		CanaryPassed:   true,
		SubsectorsDone: subsectors,
		BootCRCBefore:  baseline.BootCRC32,
		BootCRCAfter:   after.BootCRC32,
		TailCRCBefore:  baseline.TailCRC32,
		TailCRCAfter:   after.TailCRC32,
	}, nil
}

// NandInfo executes NAND_INFO (0x0020).
func (c *Client) NandInfo() (NandInfoResult, error) {
	pay, err := c.call(OpNandInfo, nil)
	if err != nil {
		return NandInfoResult{}, err
	}
	if len(pay) != 28 {
		return NandInfoResult{}, fmt.Errorf("sapp: NAND_INFO payload %d bytes want 28", len(pay))
	}
	return NandInfoResult{
		Mounted:      binary.LittleEndian.Uint32(pay[0:4]) != 0,
		TotalBlocks:  binary.LittleEndian.Uint32(pay[4:8]),
		LogicalPages: binary.LittleEndian.Uint32(pay[8:12]),
		MappedPages:  binary.LittleEndian.Uint32(pay[12:16]),
		SBSeq:        binary.LittleEndian.Uint64(pay[16:24]),
		NISIMagic:    string(bytes.TrimRight(pay[24:28], "\x00")),
	}, nil
}

// NandReadPhys executes NAND_READ_PHYS (0x0021), returning 2048B main + 64B OOB.
func (c *Client) NandReadPhys(physPage uint32) (main []byte, oob []byte, err error) {
	var req [4]byte
	binary.LittleEndian.PutUint32(req[0:4], physPage)
	pay, err := c.callReadRetry(OpNandReadPhys, req[:], 8*time.Second)
	if err != nil {
		return nil, nil, err
	}
	const want = int(sappimg.NANDPageSize + sappimg.NANDOOBSize)
	if len(pay) != want {
		return nil, nil, fmt.Errorf("sapp: NAND_READ_PHYS payload %d bytes want %d", len(pay), want)
	}
	return pay[:sappimg.NANDPageSize], pay[sappimg.NANDPageSize:], nil
}

// NandReadLogical executes NAND_READ_LOGICAL (0x0022), returning 2048B logical main data.
func (c *Client) NandReadLogical(lpn uint32) ([]byte, error) {
	var req [4]byte
	binary.LittleEndian.PutUint32(req[0:4], lpn)
	pay, err := c.callReadRetry(OpNandReadLogical, req[:], 8*time.Second)
	if err != nil {
		return nil, err
	}
	if len(pay) != int(sappimg.NANDPageSize) {
		return nil, fmt.Errorf("sapp: NAND_READ_LOGICAL payload %d bytes want %d", len(pay), sappimg.NANDPageSize)
	}
	return pay, nil
}

// NandReadPhysMulti executes NAND_READ_PHYS_MULTI (0x0023), returning count * 2112B.
func (c *Client) NandReadPhysMulti(startPage, count uint32) ([]byte, error) {
	if count == 0 || count > MaxNandPhysMulti {
		return nil, fmt.Errorf("sapp: NAND_READ_PHYS_MULTI count %d out of range [1..%d]", count, MaxNandPhysMulti)
	}
	var req [8]byte
	binary.LittleEndian.PutUint32(req[0:4], startPage)
	binary.LittleEndian.PutUint32(req[4:8], count)
	pay, err := c.callReadRetry(OpNandReadPhysMulti, req[:], 10*time.Second)
	if err != nil {
		return nil, err
	}
	want := int(count) * int(sappimg.NANDPageSize+sappimg.NANDOOBSize)
	if len(pay) != want {
		return nil, fmt.Errorf("sapp: NAND_READ_PHYS_MULTI payload %d bytes want %d", len(pay), want)
	}
	return pay, nil
}

// NandReadLogicalMulti executes NAND_READ_LOGICAL_MULTI (0x0024), returning count * 2048B.
func (c *Client) NandReadLogicalMulti(startLPN, count uint32) ([]byte, error) {
	if count == 0 || count > MaxNandLogicalMulti {
		return nil, fmt.Errorf("sapp: NAND_READ_LOGICAL_MULTI count %d out of range [1..%d]", count, MaxNandLogicalMulti)
	}
	var req [8]byte
	binary.LittleEndian.PutUint32(req[0:4], startLPN)
	binary.LittleEndian.PutUint32(req[4:8], count)
	pay, err := c.callReadRetry(OpNandReadLogicalMulti, req[:], 10*time.Second)
	if err != nil {
		return nil, err
	}
	want := int(count) * int(sappimg.NANDPageSize)
	if len(pay) != want {
		return nil, fmt.Errorf("sapp: NAND_READ_LOGICAL_MULTI payload %d bytes want %d", len(pay), want)
	}
	return pay, nil
}

// NandPullPhys reads count physical NAND pages (2048B main + 64B OOB = 2112B/page)
// starting at startPage and writes them atomically to outPath via a .part file.
// If count == 0, dumps all remaining physical pages from Hello()/NandInfo() geometry.
func (c *Client) NandPullPhys(ctx context.Context, startPage, count uint32, outPath string, progress func(done, total uint32)) (PullResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	fastBulk := c.supportsFastBulk()
	if count == 0 {
		h, err := c.Hello()
		if err != nil {
			return PullResult{}, err
		}
		blocks := h.NANDBlocks
		if ni, nerr := c.NandInfo(); nerr == nil && ni.TotalBlocks > 0 {
			blocks = ni.TotalBlocks
		}
		totalPages := blocks * h.NANDPPB
		if startPage >= totalPages {
			return PullResult{}, fmt.Errorf("sapp: startPage %d >= total physical pages %d", startPage, totalPages)
		}
		count = totalPages - startPage
	}

	var res PullResult
	res.Path = outPath
	res.Pages = count

	err := writeAtomicFile(outPath, func(w io.Writer) error {
		crcH := crc32.NewIEEE()
		shaH := sha256.New()
		mw := io.MultiWriter(w, crcH, shaH)
		var i uint32
		for i < count {
			if err := ctx.Err(); err != nil {
				return err
			}
			if fastBulk && count-i > 1 {
				batch := count - i
				if batch > MaxNandPhysMulti {
					batch = MaxNandPhysMulti
				}
				raw, err := c.NandReadPhysMulti(startPage+i, batch)
				if err != nil {
					return fmt.Errorf("sapp: NAND_READ_PHYS_MULTI page %d+%d: %w", startPage+i, batch, err)
				}
				if _, err := mw.Write(raw); err != nil {
					return err
				}
				res.Bytes += uint64(len(raw))
				i += batch
			} else {
				mainBuf, oobBuf, err := c.NandReadPhys(startPage + i)
				if err != nil {
					return fmt.Errorf("sapp: NAND_READ_PHYS page %d: %w", startPage+i, err)
				}
				if _, err := mw.Write(mainBuf); err != nil {
					return err
				}
				if _, err := mw.Write(oobBuf); err != nil {
					return err
				}
				res.Bytes += uint64(len(mainBuf) + len(oobBuf))
				i++
			}
			if progress != nil {
				progress(i, count)
			}
		}
		res.CRC32 = crcH.Sum32()
		copy(res.SHA256[:], shaH.Sum(nil))
		return nil
	})
	if err != nil {
		return PullResult{}, err
	}
	return res, nil
}

// NandPullLogical reads count logical ANAND pages (2048B/page) starting at
// startLPN and writes them atomically to outPath via a .part file.
// If count == 0, dumps all remaining logical pages reported by NAND_INFO.
func (c *Client) NandPullLogical(ctx context.Context, startLPN, count uint32, outPath string, progress func(done, total uint32)) (PullResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	fastBulk := c.supportsFastBulk()
	if count == 0 {
		info, err := c.NandInfo()
		if err != nil {
			return PullResult{}, err
		}
		total := info.LogicalPages
		if total == 0 {
			total = info.MappedPages
		}
		if startLPN >= total {
			return PullResult{}, fmt.Errorf("sapp: startLPN %d >= logical pages %d", startLPN, total)
		}
		count = total - startLPN
	}

	var res PullResult
	res.Path = outPath
	res.Pages = count

	err := writeAtomicFile(outPath, func(w io.Writer) error {
		crcH := crc32.NewIEEE()
		shaH := sha256.New()
		mw := io.MultiWriter(w, crcH, shaH)
		var i uint32
		for i < count {
			if err := ctx.Err(); err != nil {
				return err
			}
			if fastBulk && count-i > 1 {
				batch := count - i
				if batch > MaxNandLogicalMulti {
					batch = MaxNandLogicalMulti
				}
				raw, err := c.NandReadLogicalMulti(startLPN+i, batch)
				if err != nil {
					return fmt.Errorf("sapp: NAND_READ_LOGICAL_MULTI lpn %d+%d: %w", startLPN+i, batch, err)
				}
				if _, err := mw.Write(raw); err != nil {
					return err
				}
				res.Bytes += uint64(len(raw))
				i += batch
			} else {
				pageBuf, err := c.NandReadLogical(startLPN + i)
				if err != nil {
					return fmt.Errorf("sapp: NAND_READ_LOGICAL lpn %d: %w", startLPN+i, err)
				}
				if _, err := mw.Write(pageBuf); err != nil {
					return err
				}
				res.Bytes += uint64(len(pageBuf))
				i++
			}
			if progress != nil {
				progress(i, count)
			}
		}
		res.CRC32 = crcH.Sum32()
		copy(res.SHA256[:], shaH.Sum(nil))
		return nil
	})
	if err != nil {
		return PullResult{}, err
	}
	return res, nil
}

// BackupAll performs a one-shot full device backup into outDir:
//  1. Queries HELLO, STATUS, NOR_VERIFY_BOOT, NAND_INFO
//  2. Dumps NOR -> nor_full.bin (verified via target NOR_HASH)
//  3. Dumps physical NAND -> nand_phys.bin
//  4. Dumps logical ANAND -> nand_logical.bin
//  5. Writes backup_manifest.json atomically with exact byte counts, CRC-32, and SHA-256.
func (c *Client) BackupAll(ctx context.Context, outDir string, opts BackupOptions) (BackupManifest, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return BackupManifest{}, fmt.Errorf("sapp: create backup dir %s: %w", outDir, err)
	}

	hello, err := c.Hello()
	if err != nil {
		return BackupManifest{}, err
	}
	st, err := c.Status()
	if err != nil {
		return BackupManifest{}, err
	}
	bootInfo, err := c.NorVerifyBoot()
	if err != nil {
		return BackupManifest{}, err
	}
	nandInfo, err := c.NandInfo()
	if err != nil {
		return BackupManifest{}, err
	}

	manifest := BackupManifest{
		SchemaVersion:    1,
		CreatedAt:        time.Now().UTC().Format(time.RFC3339),
		Model:            hello.ModelName,
		ModelDisc:        hello.ModelDisc,
		QualLevel:        hello.QualLevel,
		QualLabel:        hello.QualLabel(),
		BuildTag:         hello.BuildTag,
		NORSize:          hello.NORSize,
		NORUnit:          hello.NORUnit,
		NORBootEnd:       hello.NORBootEnd,
		NOREGEnd:         hello.NOREGEnd,
		BootCRC32:        fmt.Sprintf("0x%08x", bootInfo.BootCRC32),
		BootSHA256:       bootInfo.BootSHA256Hex(),
		TailCRC32:        fmt.Sprintf("0x%08x", bootInfo.TailCRC32),
		LastErr:          st.LastErr,
		NANDMounted:      nandInfo.Mounted,
		NANDTotalBlocks:  nandInfo.TotalBlocks,
		NANDPPB:          hello.NANDPPB,
		NANDLogicalPages: nandInfo.LogicalPages,
		NANDMappedPages:  nandInfo.MappedPages,
		NANDSBSeq:        nandInfo.SBSeq,
		NANDNISIMagic:    nandInfo.NISIMagic,
	}

	if !opts.SkipNOR {
		norLen := opts.NORBytes
		if norLen == 0 {
			norLen = hello.NORSize
		}
		var cb func(done, total uint32)
		if opts.Progress != nil {
			cb = func(done, total uint32) { opts.Progress("nor", done, total) }
		}
		h, err := c.NorPullCtx(ctx, 0, norLen, filepath.Join(outDir, "nor_full.bin"), cb)
		if err != nil {
			return BackupManifest{}, err
		}
		manifest.Files = append(manifest.Files, BackupFileEntry{
			Name:   "nor_full.bin",
			Kind:   "nor",
			Start:  0,
			Count:  norLen,
			Bytes:  uint64(norLen),
			CRC32:  fmt.Sprintf("0x%08x", h.CRC32),
			SHA256: h.SHA256Hex(),
		})
	}

	if !opts.SkipNANDPhys {
		physCount := opts.NANDPhysPages
		if physCount == 0 {
			blocks := nandInfo.TotalBlocks
			if blocks == 0 {
				blocks = hello.NANDBlocks
			}
			physCount = blocks * hello.NANDPPB
		}
		var cb func(done, total uint32)
		if opts.Progress != nil {
			cb = func(done, total uint32) { opts.Progress("nand_phys", done, total) }
		}
		pr, err := c.NandPullPhys(ctx, 0, physCount, filepath.Join(outDir, "nand_phys.bin"), cb)
		if err != nil {
			return BackupManifest{}, err
		}
		manifest.Files = append(manifest.Files, BackupFileEntry{
			Name:   "nand_phys.bin",
			Kind:   "nand_phys",
			Start:  0,
			Count:  pr.Pages,
			Bytes:  pr.Bytes,
			CRC32:  fmt.Sprintf("0x%08x", pr.CRC32),
			SHA256: pr.SHA256Hex(),
		})
	}

	if !opts.SkipNANDLogical && nandInfo.Mounted {
		logCount := opts.NANDLogicalPages
		if logCount == 0 {
			if nandInfo.MappedPages > 0 {
				logCount = nandInfo.MappedPages
			} else {
				logCount = nandInfo.LogicalPages
			}
		}
		if logCount > 0 {
			var cb func(done, total uint32)
			if opts.Progress != nil {
				cb = func(done, total uint32) { opts.Progress("nand_logical", done, total) }
			}
			lr, err := c.NandPullLogical(ctx, 0, logCount, filepath.Join(outDir, "nand_logical.bin"), cb)
			if err != nil {
				return BackupManifest{}, err
			}
			manifest.Files = append(manifest.Files, BackupFileEntry{
				Name:   "nand_logical.bin",
				Kind:   "nand_logical",
				Start:  0,
				Count:  lr.Pages,
				Bytes:  lr.Bytes,
				CRC32:  fmt.Sprintf("0x%08x", lr.CRC32),
				SHA256: lr.SHA256Hex(),
			})
		}
	}

	rawJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return BackupManifest{}, err
	}
	rawJSON = append(rawJSON, '\n')
	manPath := filepath.Join(outDir, "backup_manifest.json")
	if err := writeAtomicFile(manPath, func(w io.Writer) error {
		_, werr := w.Write(rawJSON)
		return werr
	}); err != nil {
		return BackupManifest{}, err
	}

	return manifest, nil
}

// MemRead executes MEM_READ (0x0030) for a 4-byte-aligned address and length (4..1024).
func (c *Client) MemRead(addr uint64, length uint32) ([]byte, error) {
	if addr%4 != 0 || length < MinMemReadLen || length > MaxMemReadLen || length%4 != 0 {
		return nil, fmt.Errorf("sapp: MEM_READ requires 4B-aligned addr and len in [4..1024] (addr=0x%x len=%d)", addr, length)
	}
	var req [12]byte
	binary.LittleEndian.PutUint64(req[0:8], addr)
	binary.LittleEndian.PutUint32(req[8:12], length)
	pay, err := c.call(OpMemRead, req[:])
	if err != nil {
		return nil, err
	}
	if uint32(len(pay)) != length {
		return nil, fmt.Errorf("sapp: MEM_READ returned %d bytes want %d", len(pay), length)
	}
	return pay, nil
}

// CardInfo executes CARD_INFO (0x0040).
func (c *Client) CardInfo() (CardInfoResult, error) {
	pay, err := c.call(OpCardInfo, nil)
	if err != nil {
		return CardInfoResult{}, err
	}
	if len(pay) != 13 {
		return CardInfoResult{}, fmt.Errorf("sapp: CARD_INFO payload %d bytes want 13", len(pay))
	}
	return CardInfoResult{
		Ready:       binary.LittleEndian.Uint32(pay[0:4]) != 0,
		PartLBA:     binary.LittleEndian.Uint32(pay[4:8]),
		PartSectors: binary.LittleEndian.Uint32(pay[8:12]),
		FSType:      pay[12],
	}, nil
}

// CardRunRecovery executes CARD_RUN_RECOVERY (0x0041) to trigger NKNREC.TXT recovery.
func (c *Client) CardRunRecovery() (CardRecoveryResult, error) {
	pay, err := c.call(OpCardRunRecovery, nil)
	if err != nil {
		return CardRecoveryResult{}, err
	}
	if len(pay) != 48 {
		return CardRecoveryResult{}, fmt.Errorf("sapp: CARD_RUN_RECOVERY payload %d bytes want 48", len(pay))
	}
	var res CardRecoveryResult
	res.Status = binary.LittleEndian.Uint32(pay[0:4])
	res.UnitsWritten = binary.LittleEndian.Uint32(pay[4:8])
	res.BootCRCBefore = binary.LittleEndian.Uint32(pay[8:12])
	res.BootCRCAfter = binary.LittleEndian.Uint32(pay[12:16])
	copy(res.EGSHA256[:], pay[16:48])
	return res, nil
}

// CardBackup executes CARD_BACKUP (0x0042), instructing the camera to write
// NAND (phys/logical) and/or NOR dumps directly onto its inserted FAT32 SD card.
func (c *Client) CardBackup(scopeMask, maxNORBytes, maxNANDPages uint32) (CardBackupResult, error) {
	if scopeMask&CardBackupAll == 0 {
		return CardBackupResult{}, fmt.Errorf("sapp: CARD_BACKUP requires non-empty scope bitmask")
	}
	var req [12]byte
	binary.LittleEndian.PutUint32(req[0:4], scopeMask)
	binary.LittleEndian.PutUint32(req[4:8], maxNORBytes)
	binary.LittleEndian.PutUint32(req[8:12], maxNANDPages)
	pay, err := c.call(OpCardBackup, req[:])
	if err != nil {
		return CardBackupResult{}, err
	}
	if len(pay) != 40 {
		return CardBackupResult{}, fmt.Errorf("sapp: CARD_BACKUP payload %d bytes want 40", len(pay))
	}
	return CardBackupResult{
		Status:        binary.LittleEndian.Uint32(pay[0:4]),
		ScopeDone:     binary.LittleEndian.Uint32(pay[4:8]),
		NORBytes:      binary.LittleEndian.Uint32(pay[8:12]),
		NORCRC32:      binary.LittleEndian.Uint32(pay[12:16]),
		NANDPhysPages: binary.LittleEndian.Uint32(pay[16:20]),
		NANDPhysCRC32: binary.LittleEndian.Uint32(pay[20:24]),
		NANDLogPages:  binary.LittleEndian.Uint32(pay[24:28]),
		NANDLogCRC32:  binary.LittleEndian.Uint32(pay[28:32]),
		BootCRC32:     binary.LittleEndian.Uint32(pay[32:36]),
		TailCRC32:     binary.LittleEndian.Uint32(pay[36:40]),
	}, nil
}

// MemWriteResult summarizes MEM_WRITE (0x0031) write count and last-word readback.
type MemWriteResult struct {
	WordsWritten uint32
	LastReadback uint32
}

// DispDiagResult summarizes DISP_CTRL (0x0050) live Z 8 display telemetry.
type DispDiagResult struct {
	RC              uint32
	Flags           uint32
	Width           uint32
	Height          uint32
	FramesPresented uint32
	StageReached    uint32
	ColorPhys       uint64
	PMUPwrStat      uint32
	I2C0Diag        uint32
	DispCh0Ctrl     uint32
	DispL0Size      uint32
	DDRCAlt         uint32
	FaultTrapped    uint32
}

// Ready reports whether display_init completed cleanly.
func (d DispDiagResult) Ready() bool { return d.Flags&(1<<0) != 0 }

// RealHW reports whether real Z 8 silicon (live CRG/PLL) was detected.
func (d DispDiagResult) RealHW() bool { return d.Flags&(1<<1) != 0 }

// PanelActive reports whether the physical rear LCD panel power-on sequence ran.
func (d DispDiagResult) PanelActive() bool { return d.Flags&(1<<2) != 0 }

// BacklightOn reports whether backlight duty is non-zero.
func (d DispDiagResult) BacklightOn() bool { return d.Flags&(1<<3) != 0 }

// ScanoutActive reports whether DISP1 scanout is enabled.
func (d DispDiagResult) ScanoutActive() bool { return d.Flags&(1<<4) != 0 }

// UseLowDRAM reports whether bit33==0 DRAM (0x08_4100_0000) was selected.
func (d DispDiagResult) UseLowDRAM() bool { return d.Flags&(1<<5) != 0 }

// SPI9OK reports whether SC2007 SPI9 initialized.
func (d DispDiagResult) SPI9OK() bool { return d.Flags&(1<<6) != 0 }

// DispBusResult summarizes DISP_BUS (0x0051) SPI9 or I2C0 transactions.
type DispBusResult struct {
	RC   uint32
	Aux0 uint32
	Aux1 uint32
	Data []byte
}

// MemWrite executes MEM_WRITE (0x0031) for 1..64 32-bit words at a 4B-aligned address.
func (c *Client) MemWrite(addr uint64, words []uint32) (MemWriteResult, error) {
	if addr%4 != 0 || len(words) == 0 || len(words) > 64 {
		return MemWriteResult{}, fmt.Errorf("sapp: MEM_WRITE requires 4B-aligned addr and 1..64 words (addr=0x%x n=%d)", addr, len(words))
	}
	req := make([]byte, 12+len(words)*4)
	binary.LittleEndian.PutUint64(req[0:8], addr)
	binary.LittleEndian.PutUint32(req[8:12], uint32(len(words)))
	for i, w := range words {
		binary.LittleEndian.PutUint32(req[12+i*4:16+i*4], w)
	}
	pay, err := c.call(OpMemWrite, req)
	if err != nil {
		return MemWriteResult{}, err
	}
	if len(pay) != 8 {
		return MemWriteResult{}, fmt.Errorf("sapp: MEM_WRITE payload %d bytes want 8", len(pay))
	}
	return MemWriteResult{
		WordsWritten: binary.LittleEndian.Uint32(pay[0:4]),
		LastReadback: binary.LittleEndian.Uint32(pay[4:8]),
	}, nil
}

// DispCtrl executes DISP_CTRL (0x0050) and returns the 56-byte live telemetry snapshot.
func (c *Client) DispCtrl(action, arg0, arg1, arg2 uint8) (DispDiagResult, error) {
	req := [4]byte{action, arg0, arg1, arg2}
	pay, err := c.call(OpDispCtrl, req[:])
	if err != nil {
		return DispDiagResult{}, err
	}
	if len(pay) != 56 {
		return DispDiagResult{}, fmt.Errorf("sapp: DISP_CTRL payload %d bytes want 56", len(pay))
	}
	return DispDiagResult{
		RC:              binary.LittleEndian.Uint32(pay[0:4]),
		Flags:           binary.LittleEndian.Uint32(pay[4:8]),
		Width:           binary.LittleEndian.Uint32(pay[8:12]),
		Height:          binary.LittleEndian.Uint32(pay[12:16]),
		FramesPresented: binary.LittleEndian.Uint32(pay[16:20]),
		StageReached:    binary.LittleEndian.Uint32(pay[20:24]),
		ColorPhys:       binary.LittleEndian.Uint64(pay[24:32]),
		PMUPwrStat:      binary.LittleEndian.Uint32(pay[32:36]),
		I2C0Diag:        binary.LittleEndian.Uint32(pay[36:40]),
		DispCh0Ctrl:     binary.LittleEndian.Uint32(pay[40:44]),
		DispL0Size:      binary.LittleEndian.Uint32(pay[44:48]),
		DDRCAlt:         binary.LittleEndian.Uint32(pay[48:52]),
		FaultTrapped:    binary.LittleEndian.Uint32(pay[52:56]),
	}, nil
}

// DispSPI9Send sends 1..128 9-bit SPI9 panel words via DISP_BUS (0x0051).
func (c *Client) DispSPI9Send(words []uint16, initHW bool, delayAfterMS uint16) (DispBusResult, error) {
	if len(words) == 0 || len(words) > 128 {
		return DispBusResult{}, fmt.Errorf("sapp: DISP_BUS SPI9 requires 1..128 words (got %d)", len(words))
	}
	req := make([]byte, 4+len(words)*2)
	req[0] = DispBusSPI9Send
	if initHW {
		req[1] = 1
	}
	binary.LittleEndian.PutUint16(req[2:4], delayAfterMS)
	for i, w := range words {
		binary.LittleEndian.PutUint16(req[4+i*2:6+i*2], w&0x01FF)
	}
	pay, err := c.call(OpDispBus, req)
	if err != nil {
		return DispBusResult{}, err
	}
	if len(pay) != 12 {
		return DispBusResult{}, fmt.Errorf("sapp: DISP_BUS SPI9 payload %d bytes want 12", len(pay))
	}
	return DispBusResult{
		RC:   binary.LittleEndian.Uint32(pay[0:4]),
		Aux0: binary.LittleEndian.Uint32(pay[4:8]),
		Aux1: binary.LittleEndian.Uint32(pay[8:12]),
	}, nil
}

// DispI2C0Write writes a single register on SC2007 I2C0 via DISP_BUS (0x0051).
func (c *Client) DispI2C0Write(addr7, reg, val uint8) (DispBusResult, error) {
	req := [4]byte{DispBusI2C0Write, addr7, reg, val}
	pay, err := c.call(OpDispBus, req[:])
	if err != nil {
		return DispBusResult{}, err
	}
	if len(pay) != 12 {
		return DispBusResult{}, fmt.Errorf("sapp: DISP_BUS I2C0_WRITE payload %d bytes want 12", len(pay))
	}
	return DispBusResult{
		RC:   binary.LittleEndian.Uint32(pay[0:4]),
		Aux0: binary.LittleEndian.Uint32(pay[4:8]),
		Aux1: binary.LittleEndian.Uint32(pay[8:12]),
	}, nil
}

// DispI2C0Read reads 1..16 bytes from an I2C0 slave register via DISP_BUS (0x0051).
func (c *Client) DispI2C0Read(addr7, reg, length uint8) (DispBusResult, error) {
	if length == 0 || length > 16 {
		return DispBusResult{}, fmt.Errorf("sapp: DISP_BUS I2C0_READ length must be 1..16 (got %d)", length)
	}
	req := [4]byte{DispBusI2C0Read, addr7, reg, length}
	pay, err := c.call(OpDispBus, req[:])
	if err != nil {
		return DispBusResult{}, err
	}
	if len(pay) != 12+int(length) {
		return DispBusResult{}, fmt.Errorf("sapp: DISP_BUS I2C0_READ payload %d bytes want %d", len(pay), 12+int(length))
	}
	out := make([]byte, length)
	copy(out, pay[12:])
	return DispBusResult{
		RC:   binary.LittleEndian.Uint32(pay[0:4]),
		Aux0: binary.LittleEndian.Uint32(pay[4:8]),
		Aux1: binary.LittleEndian.Uint32(pay[8:12]),
		Data: out,
	}, nil
}

func isAllFF(b []byte) bool {
	for _, v := range b {
		if v != 0xFF {
			return false
		}
	}
	return true
}

func writeAtomicFile(outPath string, fn func(w io.Writer) error) error {
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return err
	}
	partPath := outPath + ".part"
	f, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(partPath)
		}
	}()

	if err := fn(f); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(partPath, outPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// IsProtoStatus checks whether err is an NKNS ProtoError with the given status code.
func IsProtoStatus(err error, code StatusCode) bool {
	var pe *ProtoError
	return errors.As(err, &pe) && pe.Code == code
}
