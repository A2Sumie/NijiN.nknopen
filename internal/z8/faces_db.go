// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 nknopen contributors
//
// Clean-room host codec, validator, and mutator for Nikon Z 8 (v3.12 / EX2070)
// Face Priority Gallery database (B:\NKNMDL\FACES.DB / A:\NKNMDL\FACES.DB,
// "NFDB" v1, exact 6,464 bytes) matching firmware/nknmod/ext_face_prio.h and
// firmware/nknmod/ext_face_prio.c byte-for-byte.
//
// Zero camera firmware bytes are embedded. Enabled state markers strictly use
// U+25CB ("○") and "-" (zero checkmarks), matching firmware UI policy.
package z8

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

// Frozen "NFDB" v1 binary layout constants matching firmware/nknmod/ext_face_prio.h.
const (
	FaceDBMagic        uint32 = 0x4244464E // "NFDB" LE
	FaceDBVersion      uint16 = 1
	FaceDBHdrSize             = 64
	FaceDBHdrCRCLen           = 60 // bytes [0x00..0x3B]
	FaceDBMaxPersons          = 8
	FaceDBMaxTemplates        = 3   // 0=front, 1=left-3/4, 2=right-3/4
	FaceDBDescDim             = 128 // signed int8 L2-normalized vector
	FaceDBNameCap             = 16  // NUL-terminated label (max 15 bytes)
	FaceDBPersonSize          = 800 // sizeof(fpri_person_t)
	FaceDBPayloadSize         = FaceDBPersonSize * FaceDBMaxPersons
	FaceDBTotalSize           = FaceDBHdrSize + FaceDBPayloadSize // 6,464 B exact
	FaceDBFileName            = "FACES.DB"

	FaceDBCamZ8        uint32 = 0x00002070 // NKN_EXT_CAM_Z8
	FaceDBFWZ8312      uint32 = 0x00031200 // NKN_EXT_FW_Z8_312
	FaceDBFlagHasTier2 uint8  = 1 << 0     // NKN_FPRI_DB_F_HAS_TIER2

	FaceDBTplFront   = 0
	FaceDBTplLeft34  = 1
	FaceDBTplRight34 = 2

	FaceDBQ14One           int32 = 16384 // 1.0000 in Q14 fixed-point
	FaceDBSimThreshDefQ14  int32 = 13107 // 0.80 default match threshold
	FaceDBNormTarget             = 480.0 // Firmware fpri_accum_chroma_and_pack target L2 norm
	FaceDBNormWarnMin            = 32.0
	FaceDBNormWarnMax            = 1200.0
	FaceDBMarkerOnUTF8           = "○" // U+25CB strictly (zero checkmarks)
	FaceDBMarkerOffUTF8          = "-"
	FaceDBMarkerOnASCII          = 'o'
	FaceDBMarkerOffASCII         = '-'

	// Frozen byte offsets inside fpri_db_hdr_t (64 B).
	faceDBHdrOffMagic       = 0x00
	faceDBHdrOffVersion     = 0x04
	faceDBHdrOffHdrSize     = 0x06
	faceDBHdrOffTargetCamID = 0x08
	faceDBHdrOffTargetFWVer = 0x0C
	faceDBHdrOffMaxPersons  = 0x10
	faceDBHdrOffMaxTpls     = 0x11
	faceDBHdrOffDescDim     = 0x12
	faceDBHdrOffFlags       = 0x13
	faceDBHdrOffPersonCount = 0x14
	faceDBHdrOffPayloadSize = 0x18
	faceDBHdrOffPayloadCRC  = 0x1C
	faceDBHdrOffReserved    = 0x20
	faceDBHdrOffHeaderCRC   = 0x3C

	// Frozen byte offsets inside fpri_person_t (800 B).
	faceDBPerOffActive       = 0x00
	faceDBPerOffEnabled      = 0x01
	faceDBPerOffPriorityRank = 0x02
	faceDBPerOffTplCount     = 0x03
	faceDBPerOffTier2Mask    = 0x04
	faceDBPerOffPad          = 0x05
	faceDBPerOffPersonID     = 0x08
	faceDBPerOffEnrollTS     = 0x0C
	faceDBPerOffName         = 0x10
	faceDBPerOffTplT1        = 0x20
	faceDBPerOffTplT2        = 0x1A0
)

// FaceDBDesc is a 128-byte signed int8 L2-normalized face embedding (fpri_desc_t).
type FaceDBDesc [FaceDBDescDim]int8

// L2Norm computes the Euclidean L2 norm of the 128-dim signed int8 descriptor.
func (d FaceDBDesc) L2Norm() float64 {
	var sum uint64
	for _, v := range d {
		iv := int64(v)
		sum += uint64(iv * iv)
	}
	return math.Sqrt(float64(sum))
}

// IsZero reports whether all 128 descriptor components are zero.
func (d FaceDBDesc) IsZero() bool {
	for _, v := range d {
		if v != 0 {
			return false
		}
	}
	return true
}

func faceDBIsqrt64(n uint64) uint32 {
	if n == 0 {
		return 0
	}
	bit := uint64(1) << 62
	for bit > n {
		bit >>= 2
	}
	var res uint64
	for bit != 0 {
		if n >= res+bit {
			n -= res + bit
			res = (res >> 1) + bit
		} else {
			res >>= 1
		}
		bit >>= 2
	}
	return uint32(res)
}

// FaceDescCosineQ14 computes exact pure-integer Q14 cosine similarity in
// [-16384..+16384] matching firmware/nknmod/ext_face_prio.c:fpri_cosine_q14() bit-for-bit.
func FaceDescCosineQ14(a, b FaceDBDesc) int32 {
	var dot int64
	var na2, nb2 uint64
	for i := 0; i < FaceDBDescDim; i++ {
		va := int64(a[i])
		vb := int64(b[i])
		dot += va * vb
		na2 += uint64(va * va)
		nb2 += uint64(vb * vb)
	}
	if na2 == 0 || nb2 == 0 {
		return 0
	}
	denom := faceDBIsqrt64(na2 * nb2)
	if denom == 0 {
		return 0
	}
	num := dot * int64(FaceDBQ14One)
	d64 := int64(denom)
	var res int32
	if num >= 0 {
		res = int32((num + (d64 >> 1)) / d64)
	} else {
		res = -int32(((-num) + (d64 >> 1)) / d64)
	}
	if res < -FaceDBQ14One {
		return -FaceDBQ14One
	}
	if res > FaceDBQ14One {
		return FaceDBQ14One
	}
	return res
}

// FaceDBHeader mirrors the 64-byte fpri_db_hdr_t struct in ext_face_prio.h.
type FaceDBHeader struct {
	Magic           uint32    `json:"magic"`
	MagicASCII      string    `json:"magic_ascii"`
	Version         uint16    `json:"version"`
	HdrSize         uint16    `json:"hdr_size"`
	TargetCamID     uint32    `json:"target_cam_id"`
	TargetCamIDHex  string    `json:"target_cam_id_hex"`
	TargetFWVer     uint32    `json:"target_fw_ver"`
	TargetFWVerHex  string    `json:"target_fw_ver_hex"`
	MaxPersons      uint8     `json:"max_persons"`
	MaxTemplates    uint8     `json:"max_templates"`
	DescDim         uint8     `json:"desc_dim"`
	Flags           uint8     `json:"flags"`
	HasTier2        bool      `json:"has_tier2"`
	PersonCount     uint32    `json:"person_count"`
	PayloadSize     uint32    `json:"payload_size"`
	PayloadCRC32    uint32    `json:"payload_crc32"`
	PayloadCRC32Hex string    `json:"payload_crc32_hex"`
	Reserved        [7]uint32 `json:"reserved,omitempty"`
	HeaderCRC32     uint32    `json:"header_crc32"`
	HeaderCRC32Hex  string    `json:"header_crc32_hex"`
}

// FacePerson mirrors the 800-byte fpri_person_t slot in ext_face_prio.h.
type FacePerson struct {
	Slot         int                        `json:"slot"`
	Active       bool                       `json:"active"`
	Enabled      bool                       `json:"enabled"`
	StateMarker  string                     `json:"state_marker"` // strictly "○" or "-"
	PriorityRank uint8                      `json:"priority_rank"`
	TplCount     uint8                      `json:"tpl_count"`
	Tier2Mask    uint8                      `json:"tier2_mask"`
	Pad          [3]uint8                   `json:"-"`
	PersonID     uint32                     `json:"person_id"`
	EnrollTS     uint32                     `json:"enroll_ts"`
	Name         string                     `json:"name"`
	TplT1        [FaceDBMaxTemplates]FaceDBDesc `json:"-"`
	TplT2        [FaceDBMaxTemplates]FaceDBDesc `json:"-"`
	TplT1Norms   [FaceDBMaxTemplates]float64    `json:"tpl_t1_l2_norms,omitempty"`
	TplT2Norms   [FaceDBMaxTemplates]float64    `json:"tpl_t2_l2_norms,omitempty"`
	Angles       []string                   `json:"angles,omitempty"`
}

// RefreshDerived populates derived UI and diagnostic fields on p.
func (p *FacePerson) RefreshDerived(slot int) {
	p.Slot = slot
	if p.Active && p.Enabled {
		p.StateMarker = FaceDBMarkerOnUTF8
	} else {
		p.StateMarker = FaceDBMarkerOffUTF8
	}
	angleLabels := [FaceDBMaxTemplates]string{"F", "L", "R"}
	p.Angles = nil
	for t := 0; t < FaceDBMaxTemplates; t++ {
		p.TplT1Norms[t] = p.TplT1[t].L2Norm()
		p.TplT2Norms[t] = p.TplT2[t].L2Norm()
		if p.Active && t < int(p.TplCount) {
			p.Angles = append(p.Angles, angleLabels[t])
		}
	}
}

// FaceDB holds the decoded 6,464-byte FACES.DB ("NFDB" v1) gallery.
type FaceDB struct {
	Header  FaceDBHeader                `json:"header"`
	Persons [FaceDBMaxPersons]FacePerson `json:"persons"`
}

// FacePairSimilarity records pairwise Tier-1 similarity between two enrolled persons.
type FacePairSimilarity struct {
	SlotA     int     `json:"slot_a"`
	NameA     string  `json:"name_a"`
	SlotB     int     `json:"slot_b"`
	NameB     string  `json:"name_b"`
	MaxSimQ14 int32   `json:"max_sim_q14"`
	MaxSim    float64 `json:"max_sim"`
	Collision bool    `json:"collision"`
}

// FaceDBVerifyReport holds the full diagnostic & integrity result for FACES.DB.
type FaceDBVerifyReport struct {
	Path               string               `json:"path,omitempty"`
	FileSize           int                  `json:"file_size"`
	ExpectedSize       int                  `json:"expected_size"`
	Valid              bool                 `json:"valid"`
	HeaderCRCMatch     bool                 `json:"header_crc_match"`
	PayloadCRCMatch    bool                 `json:"payload_crc_match"`
	ComputedHeaderCRC  string               `json:"computed_header_crc32_hex,omitempty"`
	ComputedPayloadCRC string               `json:"computed_payload_crc32_hex,omitempty"`
	ActiveCount        int                  `json:"active_count"`
	EnabledCount       int                  `json:"enabled_count"`
	HasTier2           bool                 `json:"has_tier2"`
	Header             *FaceDBHeader        `json:"header,omitempty"`
	Persons            []FacePerson         `json:"persons,omitempty"`
	PairwiseSim        []FacePairSimilarity `json:"pairwise_similarity,omitempty"`
	Warnings           []string             `json:"warnings,omitempty"`
	Errors             []string             `json:"errors,omitempty"`
}

// NewEmptyFaceDB creates a valid, zero-entry Nikon Z 8 v3.12 FACES.DB ("NFDB" v1).
func NewEmptyFaceDB() *FaceDB {
	db := &FaceDB{
		Header: FaceDBHeader{
			Magic:          FaceDBMagic,
			MagicASCII:     formatMagicASCII(FaceDBMagic),
			Version:        FaceDBVersion,
			HdrSize:        FaceDBHdrSize,
			TargetCamID:    FaceDBCamZ8,
			TargetCamIDHex: fmt.Sprintf("0x%04x", FaceDBCamZ8),
			TargetFWVer:    FaceDBFWZ8312,
			TargetFWVerHex: fmt.Sprintf("0x%08x", FaceDBFWZ8312),
			MaxPersons:     FaceDBMaxPersons,
			MaxTemplates:   FaceDBMaxTemplates,
			DescDim:        FaceDBDescDim,
			PayloadSize:    FaceDBPayloadSize,
		},
	}
	for i := range db.Persons {
		db.Persons[i].RefreshDerived(i)
	}
	return db
}

// ValidateFacePersonName enforces ext_face_prio.h label constraints: valid UTF-8,
// <= 15 bytes (leaving room for NUL inside char name[16]), no embedded NUL or ASCII control chars.
func ValidateFacePersonName(name string) error {
	if len(name) >= FaceDBNameCap {
		return fmt.Errorf("face label %q too long (%d B, max %d B before NUL)", name, len(name), FaceDBNameCap-1)
	}
	if !utf8.ValidString(name) {
		return fmt.Errorf("face label %q is not valid UTF-8", name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c < 0x20 || c == 0x7F {
			return fmt.Errorf("face label %q contains disallowed control byte 0x%02x at offset %d", name, c, i)
		}
	}
	return nil
}

// CountActivePersons mirrors firmware/nknmod/ext_face_prio.c:fpri_count_active_persons().
func (db *FaceDB) CountActivePersons() uint32 {
	if db == nil {
		return 0
	}
	var cnt uint32
	for i := range db.Persons {
		if db.Persons[i].Active && db.Persons[i].TplCount > 0 {
			cnt++
		}
	}
	return cnt
}

// ActivePersonsSorted returns all active slots sorted by ascending priority_rank (1 = highest),
// breaking ties by slot index.
func (db *FaceDB) ActivePersonsSorted() []FacePerson {
	if db == nil {
		return nil
	}
	var out []FacePerson
	for i := range db.Persons {
		if db.Persons[i].Active {
			p := db.Persons[i]
			p.RefreshDerived(i)
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PriorityRank != out[j].PriorityRank {
			return out[i].PriorityRank < out[j].PriorityRank
		}
		return out[i].Slot < out[j].Slot
	})
	return out
}

// SetPersonPriority updates the priority rank (1..8, 1=highest) of an active slot.
func (db *FaceDB) SetPersonPriority(slot int, priority uint8) error {
	if db == nil {
		return fmt.Errorf("nil FaceDB")
	}
	if slot < 0 || slot >= FaceDBMaxPersons {
		return fmt.Errorf("slot %d out of bounds (want 0..%d)", slot, FaceDBMaxPersons-1)
	}
	if priority < 1 || priority > FaceDBMaxPersons {
		return fmt.Errorf("priority %d out of bounds (want 1..%d)", priority, FaceDBMaxPersons)
	}
	if !db.Persons[slot].Active {
		return fmt.Errorf("slot %d is empty (no registered face)", slot)
	}
	db.Persons[slot].PriorityRank = priority
	db.Persons[slot].RefreshDerived(slot)
	return nil
}

// RenamePerson updates the label (<= 15 UTF-8/ASCII bytes) of an active slot.
func (db *FaceDB) RenamePerson(slot int, name string) error {
	if db == nil {
		return fmt.Errorf("nil FaceDB")
	}
	if slot < 0 || slot >= FaceDBMaxPersons {
		return fmt.Errorf("slot %d out of bounds (want 0..%d)", slot, FaceDBMaxPersons-1)
	}
	if !db.Persons[slot].Active {
		return fmt.Errorf("slot %d is empty (no registered face)", slot)
	}
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return fmt.Errorf("face label cannot be empty")
	}
	if err := ValidateFacePersonName(trimmed); err != nil {
		return err
	}
	db.Persons[slot].Name = trimmed
	db.Persons[slot].RefreshDerived(slot)
	return nil
}

// SetPersonEnabled toggles an active slot between ○ (enabled) and - (muted).
func (db *FaceDB) SetPersonEnabled(slot int, enabled bool) error {
	if db == nil {
		return fmt.Errorf("nil FaceDB")
	}
	if slot < 0 || slot >= FaceDBMaxPersons {
		return fmt.Errorf("slot %d out of bounds (want 0..%d)", slot, FaceDBMaxPersons-1)
	}
	if !db.Persons[slot].Active {
		return fmt.Errorf("slot %d is empty (no registered face)", slot)
	}
	db.Persons[slot].Enabled = enabled
	db.Persons[slot].RefreshDerived(slot)
	return nil
}

// DeletePerson zero-wipes slot (0..7) matching firmware/nknmod/ext_face_prio.c:fpri_gallery_delete().
func (db *FaceDB) DeletePerson(slot int) error {
	if db == nil {
		return fmt.Errorf("nil FaceDB")
	}
	if slot < 0 || slot >= FaceDBMaxPersons {
		return fmt.Errorf("slot %d out of bounds (want 0..%d)", slot, FaceDBMaxPersons-1)
	}
	db.Persons[slot] = FacePerson{}
	db.Persons[slot].RefreshDerived(slot)
	return nil
}

// EnrollPerson enrolls a face template into slot (0..7), mirroring fpri_gallery_enroll().
func (db *FaceDB) EnrollPerson(slot int, priority uint8, angleIdx int, name string, enrollTS uint32, descT1, descT2 *FaceDBDesc) error {
	if db == nil {
		return fmt.Errorf("nil FaceDB")
	}
	if slot < 0 || slot >= FaceDBMaxPersons {
		return fmt.Errorf("slot %d out of bounds (want 0..%d)", slot, FaceDBMaxPersons-1)
	}
	if angleIdx < 0 || angleIdx >= FaceDBMaxTemplates {
		return fmt.Errorf("angle index %d out of bounds (want 0..%d)", angleIdx, FaceDBMaxTemplates-1)
	}
	if priority < 1 || priority > FaceDBMaxPersons {
		return fmt.Errorf("priority %d out of bounds (want 1..%d)", priority, FaceDBMaxPersons)
	}
	if descT1 == nil && descT2 == nil {
		return fmt.Errorf("at least one Tier-1 or Tier-2 descriptor is required")
	}
	if name != "" {
		if err := ValidateFacePersonName(name); err != nil {
			return err
		}
	}

	p := &db.Persons[slot]
	if !p.Active {
		*p = FacePerson{
			Active:   true,
			Enabled:  true,
			PersonID: uint32(slot + 1),
		}
	}
	p.PriorityRank = priority
	p.EnrollTS = enrollTS
	if name != "" {
		p.Name = name
	} else if p.Name == "" {
		p.Name = fmt.Sprintf("FACE %d", slot+1)
	}
	if descT1 != nil {
		p.TplT1[angleIdx] = *descT1
	}
	if descT2 != nil {
		p.TplT2[angleIdx] = *descT2
		p.Tier2Mask |= uint8(1 << uint(angleIdx))
	}
	if int(p.TplCount) <= angleIdx {
		p.TplCount = uint8(angleIdx + 1)
	}
	p.RefreshDerived(slot)
	return nil
}

// EncodeFaceDB serializes db into the exact 6,464-byte "NFDB" v1 binary image
// with dual IEEE CRC-32 matching firmware/nknmod/ext_face_prio.c:fpri_gallery_serialize() byte-for-byte.
func EncodeFaceDB(db *FaceDB) ([]byte, error) {
	if db == nil {
		return nil, fmt.Errorf("nil FaceDB")
	}

	out := make([]byte, FaceDBTotalSize)
	le := binary.LittleEndian

	var flags uint8
	var activeCnt uint32
	for i := 0; i < FaceDBMaxPersons; i++ {
		p := db.Persons[i]
		if p.TplCount > FaceDBMaxTemplates {
			return nil, fmt.Errorf("FACES.DB slot %d invalid tpl_count %d (want 0..%d)", i, p.TplCount, FaceDBMaxTemplates)
		}
		if p.Tier2Mask&^uint8((1<<FaceDBMaxTemplates)-1) != 0 {
			return nil, fmt.Errorf("FACES.DB slot %d invalid tier2_mask 0x%02x (want bits 0..2)", i, p.Tier2Mask)
		}
		if p.Active {
			if p.PriorityRank < 1 || p.PriorityRank > FaceDBMaxPersons {
				return nil, fmt.Errorf("FACES.DB slot %d invalid priority_rank %d (want 1..%d)", i, p.PriorityRank, FaceDBMaxPersons)
			}
			if err := ValidateFacePersonName(p.Name); err != nil {
				return nil, fmt.Errorf("FACES.DB slot %d: %w", i, err)
			}
			if p.Tier2Mask != 0 {
				flags |= FaceDBFlagHasTier2
			}
			if p.TplCount > 0 {
				activeCnt++
			}
		}

		base := FaceDBHdrSize + i*FaceDBPersonSize
		if p.Active {
			out[base+faceDBPerOffActive] = 1
		}
		if p.Enabled {
			out[base+faceDBPerOffEnabled] = 1
		}
		out[base+faceDBPerOffPriorityRank] = p.PriorityRank
		out[base+faceDBPerOffTplCount] = p.TplCount
		out[base+faceDBPerOffTier2Mask] = p.Tier2Mask
		le.PutUint32(out[base+faceDBPerOffPersonID:base+faceDBPerOffPersonID+4], p.PersonID)
		le.PutUint32(out[base+faceDBPerOffEnrollTS:base+faceDBPerOffEnrollTS+4], p.EnrollTS)
		copy(out[base+faceDBPerOffName:base+faceDBPerOffName+FaceDBNameCap-1], p.Name)

		for t := 0; t < FaceDBMaxTemplates; t++ {
			off1 := base + faceDBPerOffTplT1 + t*FaceDBDescDim
			off2 := base + faceDBPerOffTplT2 + t*FaceDBDescDim
			for d := 0; d < FaceDBDescDim; d++ {
				out[off1+d] = byte(p.TplT1[t][d])
				out[off2+d] = byte(p.TplT2[t][d])
			}
		}
	}

	payCRC := crc32.ChecksumIEEE(out[FaceDBHdrSize:])

	le.PutUint32(out[faceDBHdrOffMagic:faceDBHdrOffMagic+4], FaceDBMagic)
	le.PutUint16(out[faceDBHdrOffVersion:faceDBHdrOffVersion+2], FaceDBVersion)
	le.PutUint16(out[faceDBHdrOffHdrSize:faceDBHdrOffHdrSize+2], FaceDBHdrSize)
	le.PutUint32(out[faceDBHdrOffTargetCamID:faceDBHdrOffTargetCamID+4], FaceDBCamZ8)
	le.PutUint32(out[faceDBHdrOffTargetFWVer:faceDBHdrOffTargetFWVer+4], FaceDBFWZ8312)
	out[faceDBHdrOffMaxPersons] = FaceDBMaxPersons
	out[faceDBHdrOffMaxTpls] = FaceDBMaxTemplates
	out[faceDBHdrOffDescDim] = FaceDBDescDim
	out[faceDBHdrOffFlags] = flags
	le.PutUint32(out[faceDBHdrOffPersonCount:faceDBHdrOffPersonCount+4], activeCnt)
	le.PutUint32(out[faceDBHdrOffPayloadSize:faceDBHdrOffPayloadSize+4], FaceDBPayloadSize)
	le.PutUint32(out[faceDBHdrOffPayloadCRC:faceDBHdrOffPayloadCRC+4], payCRC)
	// reserved[7] at +0x20..+0x3B remain zero, matching fpri_gallery_serialize().
	hdrCRC := crc32.ChecksumIEEE(out[:FaceDBHdrCRCLen])
	le.PutUint32(out[faceDBHdrOffHeaderCRC:faceDBHdrOffHeaderCRC+4], hdrCRC)

	return out, nil
}

// ParseFaceDB parses and strictly validates a 6,464-byte "NFDB" v1 FACES.DB image
// matching firmware/nknmod/ext_face_prio.c:fpri_gallery_deserialize().
func ParseFaceDB(raw []byte) (*FaceDB, error) {
	if len(raw) != FaceDBTotalSize {
		return nil, fmt.Errorf("FACES.DB invalid size %d B (want exact %d B)", len(raw), FaceDBTotalSize)
	}
	le := binary.LittleEndian
	hdr := parseFaceDBHeaderRaw(raw)

	if hdr.Magic != FaceDBMagic {
		return nil, fmt.Errorf("FACES.DB bad magic 0x%08x (%q), want 0x%08x (\"NFDB\")",
			hdr.Magic, hdr.MagicASCII, FaceDBMagic)
	}
	if hdr.Version != FaceDBVersion {
		return nil, fmt.Errorf("FACES.DB unsupported version %d (want %d)", hdr.Version, FaceDBVersion)
	}
	if hdr.HdrSize != FaceDBHdrSize {
		return nil, fmt.Errorf("FACES.DB invalid hdr_size %d (want %d)", hdr.HdrSize, FaceDBHdrSize)
	}
	if hdr.TargetCamID != FaceDBCamZ8 || hdr.TargetFWVer != FaceDBFWZ8312 {
		return nil, fmt.Errorf("FACES.DB incompatible target cam=0x%04x fw=0x%08x (want Z8 0x%04x / v3.12 0x%08x)",
			hdr.TargetCamID, hdr.TargetFWVer, FaceDBCamZ8, FaceDBFWZ8312)
	}

	gotHdrCRC := crc32.ChecksumIEEE(raw[:FaceDBHdrCRCLen])
	if gotHdrCRC != hdr.HeaderCRC32 {
		return nil, fmt.Errorf("FACES.DB header IEEE CRC-32 mismatch: computed 0x%08x != stored 0x%08x",
			gotHdrCRC, hdr.HeaderCRC32)
	}

	if hdr.MaxPersons != FaceDBMaxPersons || hdr.MaxTemplates != FaceDBMaxTemplates || hdr.DescDim != FaceDBDescDim {
		return nil, fmt.Errorf("FACES.DB ABI geometry mismatch: persons=%d templates=%d dim=%d (want %d/%d/%d)",
			hdr.MaxPersons, hdr.MaxTemplates, hdr.DescDim, FaceDBMaxPersons, FaceDBMaxTemplates, FaceDBDescDim)
	}
	if hdr.PayloadSize != FaceDBPayloadSize {
		return nil, fmt.Errorf("FACES.DB payload_size %d != expected %d", hdr.PayloadSize, FaceDBPayloadSize)
	}

	gotPayCRC := crc32.ChecksumIEEE(raw[FaceDBHdrSize:])
	if gotPayCRC != hdr.PayloadCRC32 {
		return nil, fmt.Errorf("FACES.DB payload IEEE CRC-32 mismatch: computed 0x%08x != stored 0x%08x",
			gotPayCRC, hdr.PayloadCRC32)
	}

	db := &FaceDB{Header: hdr}
	for i := 0; i < FaceDBMaxPersons; i++ {
		base := FaceDBHdrSize + i*FaceDBPersonSize
		rec := raw[base : base+FaceDBPersonSize]
		activeRaw := rec[faceDBPerOffActive]
		enabledRaw := rec[faceDBPerOffEnabled]
		prio := rec[faceDBPerOffPriorityRank]
		tplCnt := rec[faceDBPerOffTplCount]
		t2Mask := rec[faceDBPerOffTier2Mask]

		if activeRaw > 1 {
			return nil, fmt.Errorf("FACES.DB slot %d invalid active flag %d (want 0..1)", i, activeRaw)
		}
		if enabledRaw > 1 {
			return nil, fmt.Errorf("FACES.DB slot %d invalid enabled flag %d (want 0..1)", i, enabledRaw)
		}
		if tplCnt > FaceDBMaxTemplates {
			return nil, fmt.Errorf("FACES.DB slot %d invalid tpl_count %d (want 0..%d)", i, tplCnt, FaceDBMaxTemplates)
		}
		if t2Mask&^uint8((1<<FaceDBMaxTemplates)-1) != 0 {
			return nil, fmt.Errorf("FACES.DB slot %d invalid tier2_mask 0x%02x (want bits 0..2)", i, t2Mask)
		}
		if activeRaw == 1 && (prio < 1 || prio > FaceDBMaxPersons) {
			return nil, fmt.Errorf("FACES.DB slot %d invalid priority_rank %d (want 1..%d)", i, prio, FaceDBMaxPersons)
		}

		nameField := rec[faceDBPerOffName : faceDBPerOffName+FaceDBNameCap]
		nulIdx := bytes.IndexByte(nameField, 0)
		if nulIdx < 0 {
			return nil, fmt.Errorf("FACES.DB slot %d name is not NUL-terminated within %d bytes", i, FaceDBNameCap)
		}
		name := string(nameField[:nulIdx])
		if activeRaw == 1 {
			if err := ValidateFacePersonName(name); err != nil {
				return nil, fmt.Errorf("FACES.DB slot %d: %w", i, err)
			}
		}

		p := FacePerson{
			Slot:         i,
			Active:       activeRaw == 1,
			Enabled:      enabledRaw == 1,
			PriorityRank: prio,
			TplCount:     tplCnt,
			Tier2Mask:    t2Mask,
			Pad:          [3]uint8{rec[faceDBPerOffPad], rec[faceDBPerOffPad+1], rec[faceDBPerOffPad+2]},
			PersonID:     le.Uint32(rec[faceDBPerOffPersonID : faceDBPerOffPersonID+4]),
			EnrollTS:     le.Uint32(rec[faceDBPerOffEnrollTS : faceDBPerOffEnrollTS+4]),
			Name:         name,
		}
		for t := 0; t < FaceDBMaxTemplates; t++ {
			off1 := faceDBPerOffTplT1 + t*FaceDBDescDim
			off2 := faceDBPerOffTplT2 + t*FaceDBDescDim
			for d := 0; d < FaceDBDescDim; d++ {
				p.TplT1[t][d] = int8(rec[off1+d])
				p.TplT2[t][d] = int8(rec[off2+d])
			}
		}
		p.RefreshDerived(i)
		db.Persons[i] = p
	}

	return db, nil
}

func parseFaceDBHeaderRaw(raw []byte) FaceDBHeader {
	le := binary.LittleEndian
	hdr := FaceDBHeader{
		Magic:        le.Uint32(raw[faceDBHdrOffMagic : faceDBHdrOffMagic+4]),
		Version:      le.Uint16(raw[faceDBHdrOffVersion : faceDBHdrOffVersion+2]),
		HdrSize:      le.Uint16(raw[faceDBHdrOffHdrSize : faceDBHdrOffHdrSize+2]),
		TargetCamID:  le.Uint32(raw[faceDBHdrOffTargetCamID : faceDBHdrOffTargetCamID+4]),
		TargetFWVer:  le.Uint32(raw[faceDBHdrOffTargetFWVer : faceDBHdrOffTargetFWVer+4]),
		MaxPersons:   raw[faceDBHdrOffMaxPersons],
		MaxTemplates: raw[faceDBHdrOffMaxTpls],
		DescDim:      raw[faceDBHdrOffDescDim],
		Flags:        raw[faceDBHdrOffFlags],
		PersonCount:  le.Uint32(raw[faceDBHdrOffPersonCount : faceDBHdrOffPersonCount+4]),
		PayloadSize:  le.Uint32(raw[faceDBHdrOffPayloadSize : faceDBHdrOffPayloadSize+4]),
		PayloadCRC32: le.Uint32(raw[faceDBHdrOffPayloadCRC : faceDBHdrOffPayloadCRC+4]),
		HeaderCRC32:  le.Uint32(raw[faceDBHdrOffHeaderCRC : faceDBHdrOffHeaderCRC+4]),
	}
	for i := 0; i < 7; i++ {
		off := faceDBHdrOffReserved + i*4
		hdr.Reserved[i] = le.Uint32(raw[off : off+4])
	}
	hdr.MagicASCII = formatMagicASCII(hdr.Magic)
	hdr.TargetCamIDHex = fmt.Sprintf("0x%04x", hdr.TargetCamID)
	hdr.TargetFWVerHex = fmt.Sprintf("0x%08x", hdr.TargetFWVer)
	hdr.HasTier2 = (hdr.Flags & FaceDBFlagHasTier2) != 0
	hdr.PayloadCRC32Hex = fmt.Sprintf("0x%08x", hdr.PayloadCRC32)
	hdr.HeaderCRC32Hex = fmt.Sprintf("0x%08x", hdr.HeaderCRC32)
	return hdr
}

// VerifyFaceDB performs exhaustive header, dual-CRC32, slot bounds, L2-norm,
// UTF-8/ASCII label, priority-ordering, and pairwise embedding collision verification.
func VerifyFaceDB(raw []byte) *FaceDBVerifyReport {
	rep := &FaceDBVerifyReport{
		FileSize:     len(raw),
		ExpectedSize: FaceDBTotalSize,
	}
	if len(raw) != FaceDBTotalSize {
		rep.Errors = append(rep.Errors, fmt.Sprintf("FACES.DB invalid size %d B (want exact %d B)", len(raw), FaceDBTotalSize))
		if len(raw) >= FaceDBHdrSize {
			hdr := parseFaceDBHeaderRaw(raw)
			rep.Header = &hdr
			gotHdrCRC := crc32.ChecksumIEEE(raw[:FaceDBHdrCRCLen])
			rep.ComputedHeaderCRC = fmt.Sprintf("0x%08x", gotHdrCRC)
			rep.HeaderCRCMatch = gotHdrCRC == hdr.HeaderCRC32
		}
		return rep
	}

	hdr := parseFaceDBHeaderRaw(raw)
	rep.Header = &hdr
	rep.HasTier2 = hdr.HasTier2

	gotHdrCRC := crc32.ChecksumIEEE(raw[:FaceDBHdrCRCLen])
	rep.ComputedHeaderCRC = fmt.Sprintf("0x%08x", gotHdrCRC)
	rep.HeaderCRCMatch = gotHdrCRC == hdr.HeaderCRC32

	gotPayCRC := crc32.ChecksumIEEE(raw[FaceDBHdrSize:])
	rep.ComputedPayloadCRC = fmt.Sprintf("0x%08x", gotPayCRC)
	rep.PayloadCRCMatch = gotPayCRC == hdr.PayloadCRC32

	if hdr.Magic != FaceDBMagic {
		rep.Errors = append(rep.Errors, fmt.Sprintf("bad magic 0x%08x (%q), want 0x%08x (\"NFDB\")",
			hdr.Magic, hdr.MagicASCII, FaceDBMagic))
	}
	if hdr.Version != FaceDBVersion {
		rep.Errors = append(rep.Errors, fmt.Sprintf("unsupported version %d (want %d)", hdr.Version, FaceDBVersion))
	}
	if hdr.HdrSize != FaceDBHdrSize {
		rep.Errors = append(rep.Errors, fmt.Sprintf("invalid hdr_size %d (want %d)", hdr.HdrSize, FaceDBHdrSize))
	}
	if hdr.TargetCamID != FaceDBCamZ8 || hdr.TargetFWVer != FaceDBFWZ8312 {
		rep.Errors = append(rep.Errors, fmt.Sprintf("incompatible target cam=0x%04x fw=0x%08x (want Z8 0x%04x / v3.12 0x%08x)",
			hdr.TargetCamID, hdr.TargetFWVer, FaceDBCamZ8, FaceDBFWZ8312))
	}
	if hdr.MaxPersons != FaceDBMaxPersons || hdr.MaxTemplates != FaceDBMaxTemplates || hdr.DescDim != FaceDBDescDim {
		rep.Errors = append(rep.Errors, fmt.Sprintf("ABI geometry mismatch: max_persons=%d max_templates=%d desc_dim=%d (want %d/%d/%d)",
			hdr.MaxPersons, hdr.MaxTemplates, hdr.DescDim, FaceDBMaxPersons, FaceDBMaxTemplates, FaceDBDescDim))
	}
	if hdr.PayloadSize != FaceDBPayloadSize {
		rep.Errors = append(rep.Errors, fmt.Sprintf("payload_size %d != expected %d", hdr.PayloadSize, FaceDBPayloadSize))
	}
	if hdr.Flags&^FaceDBFlagHasTier2 != 0 {
		rep.Errors = append(rep.Errors, fmt.Sprintf("unknown header flag bits 0x%02x (only bit 0 HAS_TIER2 defined)", hdr.Flags))
	}
	if !rep.HeaderCRCMatch {
		rep.Errors = append(rep.Errors, fmt.Sprintf("header IEEE CRC-32 mismatch: computed %s != stored %s",
			rep.ComputedHeaderCRC, hdr.HeaderCRC32Hex))
	}
	if !rep.PayloadCRCMatch {
		rep.Errors = append(rep.Errors, fmt.Sprintf("payload IEEE CRC-32 mismatch: computed %s != stored %s",
			rep.ComputedPayloadCRC, hdr.PayloadCRC32Hex))
	}
	for i, rv := range hdr.Reserved {
		if rv != 0 {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("header reserved[%d] is non-zero (0x%08x)", i, rv))
		}
	}

	le := binary.LittleEndian
	persons := make([]FacePerson, FaceDBMaxPersons)
	rankSlots := make(map[uint8][]int)
	var computedCount uint32
	anyTier2 := false

	for i := 0; i < FaceDBMaxPersons; i++ {
		base := FaceDBHdrSize + i*FaceDBPersonSize
		rec := raw[base : base+FaceDBPersonSize]
		activeRaw := rec[faceDBPerOffActive]
		enabledRaw := rec[faceDBPerOffEnabled]
		prio := rec[faceDBPerOffPriorityRank]
		tplCnt := rec[faceDBPerOffTplCount]
		t2Mask := rec[faceDBPerOffTier2Mask]

		if activeRaw > 1 {
			rep.Errors = append(rep.Errors, fmt.Sprintf("slot %d: invalid active flag %d (want 0..1)", i, activeRaw))
		}
		if enabledRaw > 1 {
			rep.Errors = append(rep.Errors, fmt.Sprintf("slot %d: invalid enabled flag %d (want 0..1)", i, enabledRaw))
		}
		if tplCnt > FaceDBMaxTemplates {
			rep.Errors = append(rep.Errors, fmt.Sprintf("slot %d: invalid tpl_count %d (want 0..%d)", i, tplCnt, FaceDBMaxTemplates))
		}
		if t2Mask&^uint8((1<<FaceDBMaxTemplates)-1) != 0 {
			rep.Errors = append(rep.Errors, fmt.Sprintf("slot %d: invalid tier2_mask 0x%02x (want bits 0..2)", i, t2Mask))
		}

		nameField := rec[faceDBPerOffName : faceDBPerOffName+FaceDBNameCap]
		nulIdx := bytes.IndexByte(nameField, 0)
		var name string
		if nulIdx < 0 {
			rep.Errors = append(rep.Errors, fmt.Sprintf("slot %d: name not NUL-terminated within %d bytes", i, FaceDBNameCap))
			name = string(nameField)
		} else {
			name = string(nameField[:nulIdx])
		}

		p := FacePerson{
			Slot:         i,
			Active:       activeRaw == 1,
			Enabled:      enabledRaw == 1,
			PriorityRank: prio,
			TplCount:     tplCnt,
			Tier2Mask:    t2Mask,
			Pad:          [3]uint8{rec[faceDBPerOffPad], rec[faceDBPerOffPad+1], rec[faceDBPerOffPad+2]},
			PersonID:     le.Uint32(rec[faceDBPerOffPersonID : faceDBPerOffPersonID+4]),
			EnrollTS:     le.Uint32(rec[faceDBPerOffEnrollTS : faceDBPerOffEnrollTS+4]),
			Name:         name,
		}
		for t := 0; t < FaceDBMaxTemplates; t++ {
			off1 := faceDBPerOffTplT1 + t*FaceDBDescDim
			off2 := faceDBPerOffTplT2 + t*FaceDBDescDim
			for d := 0; d < FaceDBDescDim; d++ {
				p.TplT1[t][d] = int8(rec[off1+d])
				p.TplT2[t][d] = int8(rec[off2+d])
			}
		}
		p.RefreshDerived(i)
		persons[i] = p

		if !p.Active {
			if p.Enabled || p.TplCount != 0 || p.Tier2Mask != 0 {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("slot %d: inactive slot has non-zero metadata (enabled=%v tpl_count=%d tier2_mask=0x%x)",
					i, p.Enabled, p.TplCount, p.Tier2Mask))
			}
			continue
		}

		rep.ActiveCount++
		if p.Enabled {
			rep.EnabledCount++
		}
		if p.PriorityRank < 1 || p.PriorityRank > FaceDBMaxPersons {
			rep.Errors = append(rep.Errors, fmt.Sprintf("slot %d (%q): priority_rank %d out of bounds (want 1..%d)",
				i, p.Name, p.PriorityRank, FaceDBMaxPersons))
		} else {
			rankSlots[p.PriorityRank] = append(rankSlots[p.PriorityRank], i)
		}
		if p.TplCount == 0 {
			rep.Errors = append(rep.Errors, fmt.Sprintf("slot %d (%q): active person has tpl_count=0 (want 1..%d)",
				i, p.Name, FaceDBMaxTemplates))
		} else if p.TplCount <= FaceDBMaxTemplates {
			computedCount++
		}
		if p.PersonID == 0 {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("slot %d (%q): person_id is 0 (expected stable non-zero ID)", i, p.Name))
		}
		if nulIdx >= 0 {
			if err := ValidateFacePersonName(p.Name); err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("slot %d: %v", i, err))
			}
		}
		if p.Tier2Mask != 0 {
			anyTier2 = true
			for t := int(p.TplCount); t < FaceDBMaxTemplates; t++ {
				if p.Tier2Mask&(1<<uint(t)) != 0 {
					rep.Errors = append(rep.Errors, fmt.Sprintf("slot %d (%q): tier2_mask bit %d set beyond tpl_count=%d",
						i, p.Name, t, p.TplCount))
				}
			}
		}

		// Descriptor L2-norm sanity for every enrolled angle slot.
		limit := int(p.TplCount)
		if limit > FaceDBMaxTemplates {
			limit = FaceDBMaxTemplates
		}
		for t := 0; t < limit; t++ {
			hasT2 := (p.Tier2Mask & (1 << uint(t))) != 0
			n1 := p.TplT1Norms[t]
			n2 := p.TplT2Norms[t]
			if !hasT2 && n1 == 0 {
				rep.Errors = append(rep.Errors, fmt.Sprintf("slot %d (%q) angle %d: Tier-1 descriptor has zero L2 norm", i, p.Name, t))
			} else if n1 > 0 && (n1 < FaceDBNormWarnMin || n1 > FaceDBNormWarnMax) {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("slot %d (%q) angle %d: unusual Tier-1 L2 norm %.1f (firmware nominal ~%.0f)",
					i, p.Name, t, n1, FaceDBNormTarget))
			}
			if hasT2 {
				if n2 == 0 {
					rep.Errors = append(rep.Errors, fmt.Sprintf("slot %d (%q) angle %d: tier2_mask set but Tier-2 descriptor has zero L2 norm", i, p.Name, t))
				} else if n2 < FaceDBNormWarnMin || n2 > FaceDBNormWarnMax {
					rep.Warnings = append(rep.Warnings, fmt.Sprintf("slot %d (%q) angle %d: unusual Tier-2 L2 norm %.1f (firmware nominal ~%.0f)",
						i, p.Name, t, n2, FaceDBNormTarget))
				}
			}
		}
	}

	rep.Persons = persons

	if hdr.PersonCount != computedCount {
		rep.Errors = append(rep.Errors, fmt.Sprintf("header person_count=%d != actual active enrolled count=%d",
			hdr.PersonCount, computedCount))
	}
	if anyTier2 && !hdr.HasTier2 {
		rep.Warnings = append(rep.Warnings, "header HAS_TIER2 flag clear despite active person tier2_mask bits set")
	} else if !anyTier2 && hdr.HasTier2 {
		rep.Warnings = append(rep.Warnings, "header HAS_TIER2 flag set despite no active person having Tier-2 embeddings")
	}

	var dupRanks []uint8
	for r, slots := range rankSlots {
		if len(slots) > 1 {
			dupRanks = append(dupRanks, r)
		}
	}
	sort.Slice(dupRanks, func(i, j int) bool { return dupRanks[i] < dupRanks[j] })
	for _, r := range dupRanks {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("duplicate priority_rank %d shared by slots %v (tie broken by cosine similarity)", r, rankSlots[r]))
	}

	// Pairwise Tier-1 cosine similarity across distinct active persons.
	for i := 0; i < FaceDBMaxPersons; i++ {
		if !persons[i].Active || persons[i].TplCount == 0 {
			continue
		}
		for j := i + 1; j < FaceDBMaxPersons; j++ {
			if !persons[j].Active || persons[j].TplCount == 0 {
				continue
			}
			bestQ14 := -FaceDBQ14One
			hasPair := false
			for ti := 0; ti < int(persons[i].TplCount) && ti < FaceDBMaxTemplates; ti++ {
				if persons[i].TplT1[ti].IsZero() {
					continue
				}
				for tj := 0; tj < int(persons[j].TplCount) && tj < FaceDBMaxTemplates; tj++ {
					if persons[j].TplT1[tj].IsZero() {
						continue
					}
					sim := FaceDescCosineQ14(persons[i].TplT1[ti], persons[j].TplT1[tj])
					if !hasPair || sim > bestQ14 {
						bestQ14 = sim
						hasPair = true
					}
				}
			}
			if hasPair {
				coll := bestQ14 >= FaceDBSimThreshDefQ14
				rep.PairwiseSim = append(rep.PairwiseSim, FacePairSimilarity{
					SlotA:     i,
					NameA:     persons[i].Name,
					SlotB:     j,
					NameB:     persons[j].Name,
					MaxSimQ14: bestQ14,
					MaxSim:    float64(bestQ14) / float64(FaceDBQ14One),
					Collision: coll,
				})
				if coll {
					rep.Warnings = append(rep.Warnings, fmt.Sprintf("high embedding similarity (%.3f >= 0.800) between slot %d (%q) and slot %d (%q)",
						float64(bestQ14)/float64(FaceDBQ14One), i, persons[i].Name, j, persons[j].Name))
				}
			}
		}
	}

	rep.Valid = len(rep.Errors) == 0
	return rep
}

// VerifyFaceDBFile reads and verifies a FACES.DB file on disk.
func VerifyFaceDBFile(path string) (*FaceDBVerifyReport, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	rep := VerifyFaceDB(raw)
	rep.Path = path
	if !rep.Valid {
		return rep, fmt.Errorf("FACES.DB invalid: %s", strings.Join(rep.Errors, "; "))
	}
	return rep, nil
}

// WriteFaceDBAtomic encodes db and writes it atomically (same-dir temp + fsync +
// rename + readback byte/CRC verification) to destPath.
func WriteFaceDBAtomic(destPath string, db *FaceDB) ([]byte, error) {
	raw, err := EncodeFaceDB(db)
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(destPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("create directory %s: %w", dir, err)
		}
	}
	tmpFile, err := os.CreateTemp(dir, ".facesdb-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("write temp file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return nil, fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return nil, fmt.Errorf("atomic rename to %s: %w", destPath, err)
	}
	cleanupTmp = false

	rb, err := os.ReadFile(destPath)
	if err != nil {
		return nil, fmt.Errorf("readback %s failed: %w", destPath, err)
	}
	if !bytes.Equal(rb, raw) {
		return nil, fmt.Errorf("readback byte mismatch on %s (wrote %d B, read %d B)", destPath, len(raw), len(rb))
	}
	if _, err := ParseFaceDB(rb); err != nil {
		return nil, fmt.Errorf("readback verify failed on %s: %w", destPath, err)
	}
	return raw, nil
}

// FormatFaceDBList writes a priority-ordered summary table using strict ○ / - markers.
func FormatFaceDBList(w io.Writer, db *FaceDB, source string) {
	if w == nil || db == nil {
		return
	}
	active := db.ActivePersonsSorted()
	fmt.Fprintf(w, "Nikon Z 8 Face Priority Gallery (NFDB v%d, %d B, active=%d/%d, tier2=%v)\n",
		db.Header.Version, FaceDBTotalSize, len(active), FaceDBMaxPersons, db.Header.HasTier2)
	if source != "" {
		fmt.Fprintf(w, "  File   : %s\n", source)
	}
	fmt.Fprintf(w, "  CRC-32 : header=%s  payload=%s\n", db.Header.HeaderCRC32Hex, db.Header.PayloadCRC32Hex)
	if len(active) == 0 {
		fmt.Fprintln(w, "  (empty gallery -- no faces registered)")
		return
	}
	fmt.Fprintf(w, "  %-4s %-4s %-5s %-16s %-8s %-6s %s\n",
		"RANK", "SLOT", "STATE", "NAME", "ANGLES", "TIER2", "ID")
	for _, p := range active {
		angles := "-"
		if len(p.Angles) > 0 {
			angles = strings.Join(p.Angles, "/")
		}
		t2Str := "-"
		if p.Tier2Mask != 0 {
			t2Str = fmt.Sprintf("0x%x", p.Tier2Mask)
		}
		fmt.Fprintf(w, "  #%-3d %-4d %-5s %-16s %-8s %-6s %d\n",
			p.PriorityRank, p.Slot, p.StateMarker, p.Name, angles, t2Str, p.PersonID)
	}
}

// FormatFaceDBVerifyReport writes a detailed inspection/verification report.
func FormatFaceDBVerifyReport(w io.Writer, rep *FaceDBVerifyReport) {
	if w == nil || rep == nil {
		return
	}
	status := "VALID"
	if !rep.Valid {
		status = "INVALID"
	}
	fmt.Fprintf(w, "Nikon Z 8 Face Priority Gallery [%s] (%d / %d B)\n", status, rep.FileSize, rep.ExpectedSize)
	if rep.Path != "" {
		fmt.Fprintf(w, "  File        : %s\n", rep.Path)
	}
	if rep.Header != nil {
		h := rep.Header
		fmt.Fprintf(w, "  Format      : %q v%d (hdr=%d B, payload=%d B, slots=%d, angles=%d, dim=%d)\n",
			h.MagicASCII, h.Version, h.HdrSize, h.PayloadSize, h.MaxPersons, h.MaxTemplates, h.DescDim)
		fmt.Fprintf(w, "  Target      : cam=%s  fw=%s  flags=0x%02x (tier2=%v)\n",
			h.TargetCamIDHex, h.TargetFWVerHex, h.Flags, h.HasTier2)
		fmt.Fprintf(w, "  Header CRC  : stored=%s  computed=%s  match=%v\n",
			h.HeaderCRC32Hex, rep.ComputedHeaderCRC, rep.HeaderCRCMatch)
		fmt.Fprintf(w, "  Payload CRC : stored=%s  computed=%s  match=%v\n",
			h.PayloadCRC32Hex, rep.ComputedPayloadCRC, rep.PayloadCRCMatch)
	}
	fmt.Fprintf(w, "  Persons     : %d active (%d enabled, %d muted)\n",
		rep.ActiveCount, rep.EnabledCount, rep.ActiveCount-rep.EnabledCount)
	if len(rep.Persons) > 0 && rep.ActiveCount > 0 {
		fmt.Fprintf(w, "  %-4s %-4s %-5s %-16s %-8s %-18s %s\n",
			"SLOT", "RANK", "STATE", "NAME", "ANGLES", "T1 L2-NORMS", "TIER2")
		for _, p := range rep.Persons {
			if !p.Active {
				continue
			}
			angles := "-"
			if len(p.Angles) > 0 {
				angles = strings.Join(p.Angles, "/")
			}
			var norms []string
			for t := 0; t < int(p.TplCount) && t < FaceDBMaxTemplates; t++ {
				norms = append(norms, fmt.Sprintf("%.0f", p.TplT1Norms[t]))
			}
			normStr := "-"
			if len(norms) > 0 {
				normStr = strings.Join(norms, "/")
			}
			t2Str := "-"
			if p.Tier2Mask != 0 {
				t2Str = fmt.Sprintf("mask=0x%x", p.Tier2Mask)
			}
			fmt.Fprintf(w, "  %-4d #%-3d %-5s %-16s %-8s %-18s %s\n",
				p.Slot, p.PriorityRank, p.StateMarker, p.Name, angles, normStr, t2Str)
		}
	}
	if len(rep.PairwiseSim) > 0 {
		fmt.Fprintln(w, "  Pairwise Tier-1 Cosine Separation:")
		for _, ps := range rep.PairwiseSim {
			flag := "ok"
			if ps.Collision {
				flag = "COLLISION_RISK"
			}
			fmt.Fprintf(w, "    slot %d (%s) <-> slot %d (%s) : %.3f (%d Q14) [%s]\n",
				ps.SlotA, ps.NameA, ps.SlotB, ps.NameB, ps.MaxSim, ps.MaxSimQ14, flag)
		}
	}
	for _, warn := range rep.Warnings {
		fmt.Fprintf(w, "  WARNING     : %s\n", warn)
	}
	for _, e := range rep.Errors {
		fmt.Fprintf(w, "  ERROR       : %s\n", e)
	}
}
