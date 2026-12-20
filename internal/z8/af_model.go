// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 nknopen contributors
// Clean-room Nikon Z 8 (v3.12 / EXPEED 7 SC2007) AF / Subject-Detection Model
// Replacement Descriptor Package ("ZMD1" v1, 256-byte header) parser, packer,
// validator, JSON manifest compiler, community Z8M1 wrapper ingester, and raw
// XM6NeuPro (QDATA_*.BIN) / PCNNP v2.1 detector.
//
// Zero camera firmware bytes are embedded. All binary layouts and Z 8 v3.12
// slot constants match firmware/nknmod/mod_af_model.h byte-for-byte.
package z8

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Frozen "ZMD1" v1, community "Z8M1", and coprocessor constants (mod_af_model.h).
const (
	ZMDMagic      uint32 = 0x31444D5A // "ZMD1" LE
	ZMDVersion    uint16 = 1
	ZMDHeaderSize        = 256
	ZMDCamZ8      uint32 = 0x00002070
	ZMDFwZ8312    uint32 = 0x00031200

	Z8M1Magic      uint32 = 0x314D385A // "Z8M1" LE
	Z8M1Version    uint32 = 1
	Z8M1HeaderSize        = 64
	Z8BNMagic      uint32 = 0x4E42385A // "Z8BN" LE (BirdNP non-drop-in shim)
	Z8NPMagic      uint32 = 0x504E385A // "Z8NP" LE (FaceNP non-drop-in shim)

	PCNNPCmdStartOp uint16 = 0x4080
	PCNNPCmdHaltOp  uint16 = 0x0000

	XM6NeuProClusterMagic uint32 = 0x5AA5A55A
	XM6NeuProTargetName          = "XM6NeuPro"
	XM6NeuProWorkBufReq   uint32 = 0x00384D00
	XM6NeuProLeakyQ412    uint32 = 0x00000200

	IPUInputScaleF32Bits  uint32 = 0x3B800000 // 1.0f / 256.0f
	NP2KInputScaleF32Bits uint32 = 0x380147BB // 3.08228e-5f

	AFModelIPUBlockedSlot  uint8  = 5
	AFModelIPUBlockedMsgID uint32 = 0x02F8
	AFModelMaxOutputs             = 4
	AFModelNP2KThCount            = 10
	AFModelSchemaV1               = "nknopen.zmd.v1"
	ZMDMaxFileBytes               = 0x00400000 // AFM_MAX_FILE_BYTES (4 MiB hard ceiling)

	// Safety verdict tags for InspectAFModelFile / ScanAFModelDir.
	AFModelSafetySafe         = "SAFE"
	AFModelSafetySafeExpert   = "SAFE_EXPERT"
	AFModelSafetyBlockedSlot5 = "BLOCKED_SLOT5"
	AFModelSafetyRejected     = "REJECTED"

	// Additional registered NKNEXT 4CC IDs, host-cap masks, flags & ABI sizes (nkn_ext_abi.h / ext_*.h).
	NKNExtIDCevaHDR      uint32 = 0x52444843 // "CHDR" CevaHDR Merge/Fusion
	NKNExtIDPoseSkel     uint32 = 0x45534F50 // "POSE" Pose Skeleton AF (v1.1 NPU_CTRL|UI_INTERVENE, Slot-8/Slot-5 locked)
	NKNExtIDScopes       uint32 = 0x504F4353 // "SCOP" Real-Time Video Scopes (LV_TOOL)
	NKNExtIDFacePrio     uint32 = 0x49525046 // "FPRI" Face Priority AF (v1.1 NPU_CTRL|UI_INTERVENE, Slot-8/Slot-5 locked)
	NKNExtIDSubjEye      uint32 = 0x45594553 // "SEYE" Universal Subject Eye AF (v1.1 NPU_CTRL|UI_INTERVENE, Slot-8/Slot-5 locked)
	NKNExtIDFullDet      uint32 = 0x54444C46 // "FLDT" Full-Frame Subject Detector (v1.1 NPU_CTRL|UI_INTERVENE, Slot-8/Slot-5 locked)
	NKNHostCapV10Mask    uint32 = 0x00000FFF // v1.0 base host caps (bits 0..11, 272 B table)
	NKNHostCapV11Mask    uint32 = 0x00003FFF // v1.1 full host caps (bits 0..13, 368 B table)
	NKNExtFlagsValidMask uint32 = 0x0000003F // NKN_EXT_F_* bits 0..5

	// NKNEXT v1.1 entry opcodes (enum nkn_ext_op).
	NKNExtOpProbe    uint32 = 1
	NKNExtOpInit     uint32 = 2
	NKNExtOpRun      uint32 = 3
	NKNExtOpTick     uint32 = 4
	NKNExtOpUnload   uint32 = 5
	NKNExtOpSetParam uint32 = 6
	NKNExtOpUIRender uint32 = 7

	// NKNEXT v1.1 status/error codes (enum nkn_ext_err).
	NKNExtErrOK           uint32 = 0
	NKNExtErrBadArg       uint32 = 1
	NKNExtErrNotFound     uint32 = 2
	NKNExtErrIO           uint32 = 3
	NKNExtErrBadMagic     uint32 = 4
	NKNExtErrABIMismatch  uint32 = 5
	NKNExtErrBadHdrSize   uint32 = 6
	NKNExtErrBadHdrCRC    uint32 = 7
	NKNExtErrBadCamFW     uint32 = 8
	NKNExtErrMissingCaps  uint32 = 9
	NKNExtErrBadLoadVA    uint32 = 10
	NKNExtErrTooLarge     uint32 = 11
	NKNExtErrBadEntry     uint32 = 12
	NKNExtErrBadCRC       uint32 = 13
	NKNExtErrScratchSmall uint32 = 14
	NKNExtErrArenaBusy    uint32 = 15
	NKNExtErrShutdown     uint32 = 16
	NKNExtErrCancelled    uint32 = 17
	NKNExtErrUnsupported  uint32 = 18
	NKNExtErrNoMem        uint32 = 19
	NKNExtErrNeedBurst    uint32 = 20
	NKNExtErrDecodeFail   uint32 = 21
	NKNExtErrDSPBusy      uint32 = 22
	NKNExtErrSaveFail     uint32 = 23
	NKNExtErrInternal     uint32 = 24
	NKNExtErrSlotLocked   uint32 = 25
	NKNExtErrConflict     uint32 = 26

	// NKNEXT v1.1 NPU / IPU / UI Intervention constants (nkn_ext_abi.h).
	NKNExtNPUCoprocIPUSlot8    uint32 = 0
	NKNExtNPUCoprocNP2KM0      uint32 = 1
	NKNExtNPUCoprocNP2KRawPass uint32 = 2
	NKNExtIPUSlotScene7Locked  uint32 = 5
	NKNExtIPUSlotSandbox       uint32 = 8
	NKNExtIPUMsgScene7Locked   uint32 = 0x02F8
	NKNExtIPUMsgSlot8          uint32 = 0x0302
	NKNExtNP2KFuncM0           uint32 = 0x17
	NKNExtNP2KFuncInit         uint32 = 0x1D
	NKNExtNP2KFuncRelease      uint32 = 0x1E
	NKNExtNP2KFuncAnimal       uint32 = 0x1F
	NKNExtNP2KFuncVehicle      uint32 = 0x20
	NKNExtNP2KFuncRawMin       uint32 = 0x23
	NKNExtNP2KFuncRawMax       uint32 = 0x3F

	NKNExtSubjOSDOnly uint32 = 0
	NKNExtSubjAppend  uint32 = 1
	NKNExtSubjReplace uint32 = 2

	NKNExtIlockSuppressStockAFBox uint32 = 1 << 0
	NKNExtIlockClaimIPUSlot8      uint32 = 1 << 1
	NKNExtIlockClaimNP2KM0        uint32 = 1 << 2
	NKNExtIlockHoldPBClean        uint32 = 1 << 3
	NKNExtIlockHoldLVHUDPill      uint32 = 1 << 4
	NKNExtIlockValidMask          uint32 = 0x0000001F

	NKNExtDrawNone     uint32 = 0
	NKNExtDrawRect     uint32 = 1
	NKNExtDrawFillRect uint32 = 2
	NKNExtDrawText     uint32 = 3
	NKNExtDrawHLine    uint32 = 4
	NKNExtDrawVLine    uint32 = 5
	NKNExtDrawBoxLabel uint32 = 6

	NKNExtParamChoice uint32 = 0
	NKNExtParamSlider uint32 = 1
	NKNExtMaxParams   uint32 = 8
	NKNExtHUDPillCap  uint32 = 12

	// Frozen NKNEXT v1.1 ABI struct sizes (nkn_ext_abi.h / ext_cevahdr.h / ext_cevaburst_tripod.h / mod_playback_menu.h).
	NKNExtSubjBoxSize      = 24
	NKNExtPhotoInfoSize    = 80
	NKNExtSaveReqSize      = 64
	NKNExtProbeInfoSize    = 96
	NKNExtInitArgSize      = 32
	NKNExtTickArgSize      = 24
	NKNExtUnloadArgSize    = 16
	NKNExtKRANInSize       = 56
	NKNExtKRANOutSize      = 64
	NKNExtNPUReqSize       = 48
	NKNExtNPUResSize       = 32
	NKNExtLVFrameSize      = 32
	NKNExtNPUJobSize       = 64
	NKNExtDrawCmdSize      = 32
	NKNExtParamDescSize    = 64
	NKNExtParamValSize     = 16
	NKNExtUIRenderArgSize  = 24
	NKNExtCevaBurstReqSize = 64
	NKNExtCevaBurstResSize = 96
	NKNExtCevaHDRReqSize   = 64
	NKNExtCevaHDRResSize   = 96

	// Unified 10-mode CevaBurst ("CBRS" / CEVABRST.NKX v2.0.0, ext_cevaburst.c).
	CBRSModeOpticsSingle uint32 = 0 // Single-shot Optics FX alias (0/10)
	CBRSModeStack1x      uint32 = 1
	CBRSModeSuperRes2x   uint32 = 2
	CBRSModeHDRFusion    uint32 = 3
	CBRSModeLiveND       uint32 = 4
	CBRSModeLiveComp     uint32 = 5
	CBRSModeLighten      uint32 = 6
	CBRSModeDarken       uint32 = 7
	CBRSModeCrowdTrim    uint32 = 8
	CBRSModeFocusStack   uint32 = 9  // Wave-4 v2 14-bit RAW Focus Stacking (ext_cevaburst_fstack.h)
	CBRSModeOptics1x     uint32 = 10 // Wave-4 v2 Single-Shot Optical FX (ext_cevaburst_optics.h)
	CBRSModeMax          uint32 = 10 // Unified v2.0.0 mode ceiling (matches CBRS_MODE_MAX in ext_cevaburst.c)
	CBRSV11ModeMax       uint32 = 8  // Legacy Wave-3B v1.1.0 8-mode ceiling
	CBRSV2ModeMax        uint32 = 10 // Alias of CBRSModeMax

	CBRSLegacyModeMask  uint32 = 0x00000006 // bits 1..2 (v1.0: 1x / 2x)
	CBRSV11ModeMask     uint32 = 0x000001FE // bits 1..8 (v1.1.0: 8 unified modes)
	CBRSUnifiedModeMask uint32 = 0x000007FE // bits 1..10 (v2.0.0: 10 unified modes incl. Focus Stack & Optics 1x)
	CBRSV2ModeMask      uint32 = 0x000007FE // Alias of CBRSUnifiedModeMask
	CBRSMinHostCaps     uint32 = NKNHostCapCore | NKNHostCapArena | NKNHostCapPlaybackDB | NKNHostCapCevaDSP | NKNHostCapTDECRaw | NKNHostCapCapDRAM
	CBRSUnifiedExtFlags uint32 = NKNExtFlagPlaybackOnly | NKNExtFlagNeedsCEVA | NKNExtFlagNeedsCapDRAM | NKNExtFlagPersistentHook | NKNExtFlagSupportsCancel

	// Packed 32-bit Optical FX control word (mod_pb_cevaburst_req_t.reserved[2] / nkn_ext_cevaburst_req_t.reserved[2]).
	CBRSOptWPresetMask   uint32 = 0x0000000F
	CBRSOptWHDFShift     uint32 = 4
	CBRSOptWHDFMask      uint32 = 0x3
	CBRSOptWLoCAShift    uint32 = 6
	CBRSOptWLoCAMask     uint32 = 0x3
	CBRSOptWBloomShift   uint32 = 8
	CBRSOptWBloomMask    uint32 = 0x7F
	CBRSOptWKneeShift    uint32 = 15
	CBRSOptWKneeMask     uint32 = 0x7F
	CBRSOptWLaCAShift    uint32 = 22
	CBRSOptWLaCAMask     uint32 = 0x1F
	CBRSOptWChainShift   uint32 = 27
	CBRSOptWChainMask    uint32 = 0x3
	CBRSOptWChainBoth    uint32 = 0
	CBRSOptWChainGrade   uint32 = 1
	CBRSOptWChainClean   uint32 = 2
	CBRSOptWGrainShift   uint32 = 29
	CBRSOptWGrainMask    uint32 = 0x7
	CBRSOptWHiCABefore   uint32 = 1 << 0
	CBRSOptWHiLacaFlip   uint32 = 1 << 1
	CBRSOptWFCABeforeHDF uint32 = CBRSOptWHiCABefore // legacy alias (moved to high 32-bit word)
	CBRSOptWFLacaFlip    uint32 = CBRSOptWHiLacaFlip // legacy alias (moved to high 32-bit word)

	// Backward-compatible result telemetry bits in nkn_ext_cevaburst_res_t.reserved[0].
	CBRSResFIMUUsed       uint32 = 1 << 8
	CBRSResFIMUSeeds      uint32 = 1 << 9
	CBRSResFIMUTripod     uint32 = 1 << 9
	CBRSResFOpticsApplied uint32 = 1 << 10
	CBRSResOptStagesShift uint32 = 12

	CBRSParamMode      uint32 = 1
	CBRSParamLCThresh  uint32 = 2
	CBRSParamWarmupK   uint32 = 3
	CBRSParamOptPreset uint32 = 4
	CBRSParamCount     uint32 = 4
	CBRSLCThreshMin    uint32 = 16
	CBRSLCThreshMax    uint32 = 512
	CBRSLCThreshStep   uint32 = 16
	CBRSLCThreshDef    uint32 = 64

	CBRSTripodCtxMagic     uint32 = 0x50525443 // "CTRP" LE
	CBRSTripodCtxSize             = 96
	CBRSTripodCtxAccSumOff        = 0x38
	CBRSTripodLiveND       uint32 = 1
	CBRSTripodLiveComp     uint32 = 2
	CBRSTripodLighten      uint32 = 3
	CBRSTripodDarken       uint32 = 4
	CBRSTripodCrowdTrim    uint32 = 5

	ModPBCevaBurstMagic   uint32 = 0x54534243 // "CBST" LE
	ModPBCevaBurstReqSize        = 768
	ModPBCevaBurstCRCOff         = 764

	// CevaHDR ("CHDR", ext_cevahdr.h) standalone modes.
	CHDRModeTonemap14b   uint32 = 1
	CHDRModeLinear16b    uint32 = 2
	CHDRModeExposureFuse uint32 = 3
	CHDRModeMask         uint32 = 0x0000000E // bits 1..3

	// Custom NPU Pipeline ("NPUP" / NPUCSTM.NKX v1.1 ABI, ext_npu_custom.h).
	NPUPExtFlags        uint32 = NKNExtFlagNeedsIPU | NKNExtFlagPersistentHook
	NPUPMinHostCaps     uint32 = NKNHostCapCore | NKNHostCapFS | NKNHostCapIPUNPU | NKNHostCapNPUCtrl | NKNHostCapUIIntervene
	NPUPModeMask        uint32 = (1 << NKNExtSubjOSDOnly) | (1 << NKNExtSubjAppend) | (1 << NKNExtSubjReplace)
	NPUPModeCount       uint32 = 3
	NPUPParamInjectMode uint32 = 1
	NPUPParamConfThresh uint32 = 2
	NPUPConfMinPct      uint32 = 20
	NPUPConfMaxPct      uint32 = 95
	NPUPConfStepPct     uint32 = 5
	NPUPConfDefaultPct  uint32 = 50
	NPUPOutTensorCap    uint32 = 0x4000
	NPUPStageBufCap     uint32 = 0x1A000
	NPUPSlotPolicyDesc         = "IPU Slot 8 (0x0302) sandbox only; Slot 5 (0x02F8 / 760 AE/AWB/ADL) HARD-BLOCKED"

	// Pose Skeleton AF ("POSE" / POSESKEL.NKX v1.1, ext_pose_skel.h).
	PoseModeCount uint32 = 3
	PoseModeMask  uint32 = NPUPModeMask // bits 0..2: OSD / APPEND / REPLACE

	// Real-Time Video Scopes ("SCOP" / NKNSCOP.NKX v1.0..v1.2, ext_scopes.h).
	ScopModeOff         uint32 = 0
	ScopModeWaveform    uint32 = 1
	ScopModeRGBParade   uint32 = 2
	ScopModeVector      uint32 = 3
	ScopModeFalseColor  uint32 = 4
	ScopModeWaveVec     uint32 = 5
	ScopModeFCFull      uint32 = 6
	ScopModeRawHeadroom uint32 = 7
	ScopV10ModeCount    uint32 = 6
	ScopV10ModeMask     uint32 = 0x0000003F // bits 0..5 (v1.0.0)
	ScopV11ModeCount    uint32 = 7
	ScopV11ModeMask     uint32 = 0x0000007F // bits 0..6 (v1.1.0, adds Full False Color)
	ScopModeCount       uint32 = 8
	ScopModeMask        uint32 = 0x000000FF // bits 0..7 (v1.2.0, adds 14-bit Linear Bayer RAW Headroom)

	// Face Priority AF ("FPRI" / FACEPRIO.NKX v1.1, ext_face_prio.h).
	FpriModeOff     uint32 = 0
	FpriModeActive  uint32 = 1
	FpriModeOSDOnly uint32 = 2
	FpriModeCount   uint32 = 3
	FpriModeMask    uint32 = 0x00000007 // bits 0..2

	// Universal Subject Eye AF ("SEYE" / SUBJEYE.NKX v1.1, ext_subjeye.h).
	SeyeModeAuto    uint32 = 0
	SeyeModeHuman   uint32 = 1
	SeyeModeAnimal  uint32 = 2
	SeyeModeBird    uint32 = 3
	SeyeModeVehicle uint32 = 4
	SeyeModeCount   uint32 = 5
	SeyeModeMask    uint32 = 0x0000001F // bits 0..4: Auto, Human, Animal, Bird, Vehicle

	// Full-Frame Subject Detector ("FLDT" / FULLDET.NKX v1.0, ext_fulldet.h).
	FullDetModeOff      uint32 = 0
	FullDetModeAuto     uint32 = 1
	FullDetModePeople   uint32 = 2
	FullDetModeAnimal   uint32 = 3
	FullDetModeVehicle  uint32 = 4
	FullDetModeBird     uint32 = 5
	FullDetModeAirplane uint32 = 6
	FullDetModeCount    uint32 = 7
	FullDetModeMask     uint32 = 0x0000007F // bits 0..6
)

// Coprocessor & payload layout kinds (enum nkn_zmd_coproc).
const (
	ZMDCoprocNone             uint16 = 0
	ZMDCoprocIPUPCNNPCmd      uint16 = 1
	ZMDCoprocIPUPCNNPFull     uint16 = 2
	ZMDCoprocNP2KCDNNFull     uint16 = 3
	ZMDCoprocNP2KCDNNWtPatch  uint16 = 4
	ZMDCoprocNP2KCustomS0     uint16 = 5
	ZMDCoprocARM64NEON        uint16 = 6
)

// Target subject categories (enum nkn_zmd_subject; Slot 5 / 760 omitted).
const (
	ZMDSubjNone     uint8 = 0
	ZMDSubjPeople   uint8 = 1
	ZMDSubjEye32    uint8 = 2
	ZMDSubjRoll32   uint8 = 3
	ZMDSubjAnimal   uint8 = 4
	ZMDSubjVehicle  uint8 = 5
	ZMDSubjBird     uint8 = 6
	ZMDSubjAirplane uint8 = 7
	ZMDSubjSandbox8 uint8 = 8
	ZMDSubjAutoVeh  uint8 = 9
	ZMDSubjAutoAni  uint8 = 10
	ZMDSubjCustomM0 uint8 = 11
)

// Tensor dtypes, layouts, color spaces, quantization schemes, rollback policies.
const (
	ZMDDtypeNone  uint8 = 0
	ZMDDtypeFP16  uint8 = 1
	ZMDDtypeU8    uint8 = 2
	ZMDDtypeINT16 uint8 = 3
	ZMDDtypeINT8  uint8 = 4
	ZMDDtypeFP32  uint8 = 5

	ZMDLayoutCHWPlanar uint8 = 0
	ZMDLayoutNHWC      uint8 = 1

	ZMDColorRGBU8Div256 uint8 = 0
	ZMDColorYUVU8       uint8 = 1
	ZMDColorRAWU8       uint8 = 2

	ZMDQuantIPUFP16       uint8 = 0
	ZMDQuantNP2KINT16QAT  uint8 = 1
	ZMDQuantINT8          uint8 = 2

	ZMDRollbackAutoStock  uint8 = 0
	ZMDRollbackQuarantine uint8 = 1
)

// Safety & policy flags (ZMD_FLAG_*).
const (
	ZMDFlagAllowHotswap   uint32 = 1 << 0
	ZMDFlagAllowBootload  uint32 = 1 << 1
	ZMDFlagSmokeVerify    uint32 = 1 << 2
	ZMDFlagStrictTensors  uint32 = 1 << 3
	ZMDFlagHasNP2KTh      uint32 = 1 << 4
	ZMDFlagNonCommercial  uint32 = 1 << 5
	ZMDFlagExpertSlot     uint32 = 1 << 6
	ZMDFlagRequiresReinit uint32 = 1 << 7
)

const slot5LockoutErrorMsg = "HARD-BLOCKED: IPU Slot 5 (0x02F8 / 760) is Nikon's 7-class Scene/Lighting classifier for AE metering, AWB white balance, and Active D-Lighting (NOT an AF subject detector); packing or loading Slot 5 is unconditionally refused to protect camera metering and WB"

// ZMDTensor matches nkn_zmd_tensor_t (12 bytes LE).
type ZMDTensor struct {
	Width    uint16 `json:"w"`
	Height   uint16 `json:"h"`
	Channels uint16 `json:"c"`
	DType    uint8  `json:"dtype_id"`
	DTypeStr string `json:"dtype,omitempty"`
	Layout   uint8  `json:"layout_id,omitempty"`
	BufOff   uint32 `json:"buf_off"`
}

// AFModelSlotSpec describes one frozen Nikon Z 8 v3.12 IPU or NP2K model slot.
type AFModelSlotSpec struct {
	Engine        string      `json:"engine"`
	Slot          uint8       `json:"slot"`
	Alias         string      `json:"alias"`
	Name          string      `json:"name"`
	SubjectCat    uint8       `json:"subject_cat"`
	RPCOrMsgID    uint32      `json:"rpc_or_msg_id"`
	RPCOrMsgIDHex string      `json:"rpc_or_msg_id_hex"`
	S4ROVA        uint32      `json:"s4ro_va"`
	S4ROVAHex     string      `json:"s4ro_va_hex"`
	SUBPPA        uint64      `json:"subp_pa"`
	SUBPPAHex     string      `json:"subp_pa_hex"`
	DirRelOff     uint32      `json:"dir_rel_off,omitempty"`
	MaxSlotCap    uint32      `json:"max_slot_cap"`
	StockBlobSize uint32      `json:"stock_blob_size"`
	CmdOff        uint32      `json:"cmd_off,omitempty"`
	StockCmdSize  uint32      `json:"stock_cmd_size,omitempty"`
	WorkBufReq    uint32      `json:"work_buf_req"`
	DefaultCoproc uint16      `json:"default_coproc"`
	InputTensor   ZMDTensor   `json:"input_tensor"`
	OutputTensors []ZMDTensor `json:"output_tensors,omitempty"`
	NumClasses    uint16      `json:"num_classes"`
	NumAnchors    uint16      `json:"num_anchors"`
	Expert        bool        `json:"expert"`
	Blocked       bool        `json:"blocked"`
	Policy        string      `json:"policy"`
	BlockReason   string      `json:"block_reason,omitempty"`
	CompatHashHex string      `json:"compat_hash32_hex,omitempty"`
}

// Frozen Z 8 v3.12 9-slot IPU + 3-slot NP2K table (mod_af_model.h).
var z8AFModelSlots = []AFModelSlotSpec{
	// ---- 9 IPU / CvAcc PCNNP v2.1 slots (SUBP Norm-NC RW) ----
	{
		Engine: "IPU", Slot: 0, Alias: "700", Name: "People (Body/Head/Face)",
		SubjectCat: ZMDSubjPeople, RPCOrMsgID: 0x02BC, S4ROVA: 0x42030000, SUBPPA: 0x0A00CEC000,
		DirRelOff: 0x000000, MaxSlotCap: 0x140000, StockBlobSize: 0x13DAE0, CmdOff: 0xF0, StockCmdSize: 0x13D9EC, WorkBufReq: 0x60000,
		DefaultCoproc: ZMDCoprocIPUPCNNPCmd,
		InputTensor:   ZMDTensor{Width: 384, Height: 256, Channels: 3, DType: ZMDDtypeU8},
		OutputTensors: []ZMDTensor{
			{Width: 12, Height: 8, Channels: 8, DType: ZMDDtypeFP16, BufOff: 0x0000},
			{Width: 24, Height: 16, Channels: 8, DType: ZMDDtypeFP16, BufOff: 0x0800},
			{Width: 24, Height: 16, Channels: 8, DType: ZMDDtypeFP16, BufOff: 0x2000},
			{Width: 24, Height: 16, Channels: 8, DType: ZMDDtypeFP16, BufOff: 0x3800},
		},
		NumClasses: 3, NumAnchors: 2, Policy: "ALLOW",
	},
	{
		Engine: "IPU", Slot: 1, Alias: "710", Name: "Eye32 (Stage-2 Human Eye Heatmap)",
		SubjectCat: ZMDSubjEye32, RPCOrMsgID: 0x02C6, S4ROVA: 0x42170000, SUBPPA: 0x0A00E2C000,
		DirRelOff: 0x140000, MaxSlotCap: 0x030000, StockBlobSize: 0x020610, CmdOff: 0x90, StockCmdSize: 0x020576, WorkBufReq: 0,
		DefaultCoproc: ZMDCoprocIPUPCNNPCmd,
		InputTensor:   ZMDTensor{Width: 32, Height: 32, Channels: 3, DType: ZMDDtypeU8},
		OutputTensors: []ZMDTensor{
			{Width: 32, Height: 32, Channels: 2, DType: ZMDDtypeFP16, BufOff: 0x0000},
		},
		NumClasses: 2, NumAnchors: 0, Expert: true, Policy: "EXPERT",
	},
	{
		Engine: "IPU", Slot: 2, Alias: "720", Name: "Roll32 (Face 12-Bin Roll Classifier)",
		SubjectCat: ZMDSubjRoll32, RPCOrMsgID: 0x02D0, S4ROVA: 0x421A0000, SUBPPA: 0x0A00E5C000,
		DirRelOff: 0x170000, MaxSlotCap: 0x050000, StockBlobSize: 0x042DC0, CmdOff: 0x90, StockCmdSize: 0x03CD24, WorkBufReq: 0,
		DefaultCoproc: ZMDCoprocIPUPCNNPCmd,
		InputTensor:   ZMDTensor{Width: 32, Height: 32, Channels: 3, DType: ZMDDtypeU8},
		OutputTensors: []ZMDTensor{
			{Width: 12, Height: 1, Channels: 1, DType: ZMDDtypeFP16, BufOff: 0x0000},
		},
		NumClasses: 12, NumAnchors: 0, Expert: true, Policy: "EXPERT",
	},
	{
		Engine: "IPU", Slot: 3, Alias: "740", Name: "Animal (Body/Head/Eye)",
		SubjectCat: ZMDSubjAnimal, RPCOrMsgID: 0x02E4, S4ROVA: 0x421F0000, SUBPPA: 0x0A00EAC000,
		DirRelOff: 0x1C0000, MaxSlotCap: 0x120000, StockBlobSize: 0x11CA00, CmdOff: 0xB0, StockCmdSize: 0x11C944, WorkBufReq: 0x60000,
		DefaultCoproc: ZMDCoprocIPUPCNNPCmd,
		InputTensor:   ZMDTensor{Width: 384, Height: 256, Channels: 3, DType: ZMDDtypeU8},
		OutputTensors: []ZMDTensor{
			{Width: 24, Height: 16, Channels: 30, DType: ZMDDtypeFP16, BufOff: 0x0000},
			{Width: 12, Height: 8, Channels: 30, DType: ZMDDtypeFP16, BufOff: 0x5A00},
		},
		NumClasses: 10, NumAnchors: 4, Policy: "ALLOW",
	},
	{
		Engine: "IPU", Slot: 4, Alias: "750", Name: "Vehicle (Car/Cab/Helmet)",
		SubjectCat: ZMDSubjVehicle, RPCOrMsgID: 0x02EE, S4ROVA: 0x42490000, SUBPPA: 0x0A00FCC000,
		DirRelOff: 0x2E0000, MaxSlotCap: 0x120000, StockBlobSize: 0x113F30, CmdOff: 0xB0, StockCmdSize: 0x113E7E, WorkBufReq: 0x60000,
		DefaultCoproc: ZMDCoprocIPUPCNNPCmd,
		InputTensor:   ZMDTensor{Width: 384, Height: 256, Channels: 3, DType: ZMDDtypeU8},
		OutputTensors: []ZMDTensor{
			{Width: 24, Height: 16, Channels: 26, DType: ZMDDtypeFP16, BufOff: 0x0000},
			{Width: 12, Height: 8, Channels: 26, DType: ZMDDtypeFP16, BufOff: 0x4E00},
		},
		NumClasses: 8, NumAnchors: 4, Policy: "ALLOW",
	},
	{
		Engine: "IPU", Slot: 5, Alias: "760", Name: "Scene AE/AWB/ADL (7-Class Lighting)",
		SubjectCat: ZMDSubjNone, RPCOrMsgID: 0x02F8, S4ROVA: 0x42730000, SUBPPA: 0x0A010EC000,
		DirRelOff: 0x400000, MaxSlotCap: 0x100000, StockBlobSize: 0x0F632E, CmdOff: 0x90, StockCmdSize: 0x0C5E3A, WorkBufReq: 0xC0000,
		DefaultCoproc: ZMDCoprocNone,
		InputTensor:   ZMDTensor{Width: 384, Height: 256, Channels: 3, DType: ZMDDtypeU8},
		OutputTensors: []ZMDTensor{
			{Width: 7, Height: 1, Channels: 1, DType: ZMDDtypeFP16, BufOff: 0x0000},
		},
		NumClasses: 7, NumAnchors: 0, Blocked: true, Policy: "HARD-BLOCKED",
		BlockReason: slot5LockoutErrorMsg,
	},
	{
		Engine: "IPU", Slot: 6, Alias: "744", Name: "Bird (Body/Head/Eye)",
		SubjectCat: ZMDSubjBird, RPCOrMsgID: 0x02E8, S4ROVA: 0x42310000, SUBPPA: 0x0A011EC000,
		DirRelOff: 0x500000, MaxSlotCap: 0x180000, StockBlobSize: 0x178EE0, CmdOff: 0xB0, StockCmdSize: 0x178E2E, WorkBufReq: 0x60000,
		DefaultCoproc: ZMDCoprocIPUPCNNPCmd,
		InputTensor:   ZMDTensor{Width: 384, Height: 256, Channels: 3, DType: ZMDDtypeU8},
		OutputTensors: []ZMDTensor{
			{Width: 24, Height: 16, Channels: 22, DType: ZMDDtypeFP16, BufOff: 0x0000},
			{Width: 12, Height: 8, Channels: 33, DType: ZMDDtypeFP16, BufOff: 0x4200},
		},
		NumClasses: 6, NumAnchors: 5, Policy: "ALLOW",
	},
	{
		Engine: "IPU", Slot: 7, Alias: "754", Name: "Airplane (Fuselage/Nose/Cockpit)",
		SubjectCat: ZMDSubjAirplane, RPCOrMsgID: 0x02F2, S4ROVA: 0x425B0000, SUBPPA: 0x0A0136C000,
		DirRelOff: 0x680000, MaxSlotCap: 0x180000, StockBlobSize: 0x178280, CmdOff: 0xB0, StockCmdSize: 0x1781C6, WorkBufReq: 0x60000,
		DefaultCoproc: ZMDCoprocIPUPCNNPCmd,
		InputTensor:   ZMDTensor{Width: 384, Height: 256, Channels: 3, DType: ZMDDtypeU8},
		OutputTensors: []ZMDTensor{
			{Width: 24, Height: 16, Channels: 26, DType: ZMDDtypeFP16, BufOff: 0x0000},
			{Width: 12, Height: 8, Channels: 26, DType: ZMDDtypeFP16, BufOff: 0x4E00},
		},
		NumClasses: 3, NumAnchors: 4, Policy: "ALLOW",
	},
	{
		Engine: "IPU", Slot: 8, Alias: "770", Name: "Sandbox (Unloaded Aux 8-Anchor)",
		SubjectCat: ZMDSubjSandbox8, RPCOrMsgID: 0x0302, S4ROVA: 0x42830000, SUBPPA: 0x0A014EC000,
		DirRelOff: 0x800000, MaxSlotCap: 0x1D0000, StockBlobSize: 0x1C1E60, CmdOff: 0xB0, StockCmdSize: 0x1C1DAA, WorkBufReq: 0x60000,
		DefaultCoproc: ZMDCoprocIPUPCNNPFull,
		InputTensor:   ZMDTensor{Width: 384, Height: 256, Channels: 3, DType: ZMDDtypeU8},
		OutputTensors: []ZMDTensor{
			{Width: 24, Height: 16, Channels: 24, DType: ZMDDtypeFP16, BufOff: 0x0000},
			{Width: 12, Height: 8, Channels: 24, DType: ZMDDtypeFP16, BufOff: 0x4800},
		},
		NumClasses: 1, NumAnchors: 8, Expert: true, Policy: "SANDBOX",
	},
	// ---- 3 DSP #2 / NeuPro-S NP2K slots (SUBP Norm-NC RW) ----
	{
		Engine: "NP2K", Slot: 0, Alias: "M0", Name: "Reserved Custom NP2K Slot 0 (CMdcskNp)",
		SubjectCat: ZMDSubjCustomM0, RPCOrMsgID: 0x0017, S4ROVA: 0, SUBPPA: 0x0A022F0000,
		MaxSlotCap: 0x180000, StockBlobSize: 0, WorkBufReq: XM6NeuProWorkBufReq,
		DefaultCoproc: ZMDCoprocNP2KCustomS0,
		InputTensor:   ZMDTensor{Width: 384, Height: 256, Channels: 3, DType: ZMDDtypeU8},
		Expert: true, Policy: "EXPERT",
	},
	{
		Engine: "NP2K", Slot: 1, Alias: "M1", Name: "Auto Vehicle & Airplane (CVehicleDetectionApi)",
		SubjectCat: ZMDSubjAutoVeh, RPCOrMsgID: 0x0020, S4ROVA: 0x41D10E30, SUBPPA: 0x0A02470000,
		MaxSlotCap: 0x180000, StockBlobSize: 0x0FE9B0, WorkBufReq: XM6NeuProWorkBufReq,
		DefaultCoproc: ZMDCoprocNP2KCDNNFull,
		InputTensor:   ZMDTensor{Width: 384, Height: 256, Channels: 3, DType: ZMDDtypeU8},
		OutputTensors: []ZMDTensor{
			{Width: 24, Height: 16, Channels: 26, DType: ZMDDtypeINT16, BufOff: 0x0000},
			{Width: 12, Height: 8, Channels: 26, DType: ZMDDtypeINT16, BufOff: 0x0000},
		},
		NumClasses: 8, NumAnchors: 4, Policy: "ALLOW",
	},
	{
		Engine: "NP2K", Slot: 2, Alias: "M2", Name: "Auto Animal & Bird (CAnimalDetectionApi)",
		SubjectCat: ZMDSubjAutoAni, RPCOrMsgID: 0x001F, S4ROVA: 0x41E0F7E0, SUBPPA: 0x0A025F0000,
		MaxSlotCap: 0x110000, StockBlobSize: 0x108770, WorkBufReq: XM6NeuProWorkBufReq,
		DefaultCoproc: ZMDCoprocNP2KCDNNFull,
		InputTensor:   ZMDTensor{Width: 384, Height: 256, Channels: 3, DType: ZMDDtypeU8},
		OutputTensors: []ZMDTensor{
			{Width: 24, Height: 16, Channels: 30, DType: ZMDDtypeINT16, BufOff: 0x0000},
			{Width: 12, Height: 8, Channels: 30, DType: ZMDDtypeINT16, BufOff: 0x0000},
		},
		NumClasses: 10, NumAnchors: 4, Policy: "ALLOW",
	},
}

func init() {
	for i := range z8AFModelSlots {
		s := &z8AFModelSlots[i]
		s.RPCOrMsgIDHex = fmt.Sprintf("0x%04x", s.RPCOrMsgID)
		s.S4ROVAHex = fmt.Sprintf("0x%08x", s.S4ROVA)
		s.SUBPPAHex = fmt.Sprintf("0x%010x", s.SUBPPA)
		s.InputTensor.DTypeStr = ZMDDtypeName(s.InputTensor.DType)
		for j := range s.OutputTensors {
			s.OutputTensors[j].DTypeStr = ZMDDtypeName(s.OutputTensors[j].DType)
		}
		s.CompatHashHex = fmt.Sprintf("0x%08x", s.CompatHash32())
	}
}

// CompatHash32 computes the deterministic clean-room schema compatibility CRC-32
// for a frozen Z 8 v3.12 slot (camera, FW, engine, slot, RPC ID, addresses,
// capacities, tensor contract, class/anchor geometry). Zero OEM bytes required.
func (s AFModelSlotSpec) CompatHash32() uint32 {
	var buf bytes.Buffer
	le := binary.LittleEndian
	w32 := func(v uint32) {
		var b [4]byte
		le.PutUint32(b[:], v)
		buf.Write(b[:])
	}
	w64 := func(v uint64) {
		var b [8]byte
		le.PutUint64(b[:], v)
		buf.Write(b[:])
	}
	w16 := func(v uint16) {
		var b [2]byte
		le.PutUint16(b[:], v)
		buf.Write(b[:])
	}
	buf.WriteString("ZMD1-SCHEMA-Z8-312:")
	buf.WriteString(s.Engine)
	buf.WriteByte(0)
	w32(ZMDCamZ8)
	w32(ZMDFwZ8312)
	buf.WriteByte(s.Slot)
	buf.WriteByte(s.SubjectCat)
	w32(s.RPCOrMsgID)
	w32(s.S4ROVA)
	w64(s.SUBPPA)
	w32(s.MaxSlotCap)
	w32(s.CmdOff)
	w32(s.StockCmdSize)
	w32(s.StockBlobSize)
	w32(s.WorkBufReq)
	w16(s.NumClasses)
	w16(s.NumAnchors)
	writeTensor := func(t ZMDTensor) {
		w16(t.Width)
		w16(t.Height)
		w16(t.Channels)
		buf.WriteByte(t.DType)
		buf.WriteByte(t.Layout)
		w32(t.BufOff)
	}
	writeTensor(s.InputTensor)
	buf.WriteByte(byte(len(s.OutputTensors)))
	for _, ot := range s.OutputTensors {
		writeTensor(ot)
	}
	return crc32.ChecksumIEEE(buf.Bytes())
}

// ListAFModelSlots returns a copy of all 12 frozen Z 8 v3.12 slots (9 IPU + 3 NP2K).
func ListAFModelSlots() []AFModelSlotSpec {
	out := make([]AFModelSlotSpec, len(z8AFModelSlots))
	for i, s := range z8AFModelSlots {
		cp := s
		if len(s.OutputTensors) > 0 {
			cp.OutputTensors = append([]ZMDTensor(nil), s.OutputTensors...)
		}
		out[i] = cp
	}
	return out
}

// LookupIPUSlot looks up an IPU PCNNP slot 0..8.
func LookupIPUSlot(slot uint8) (AFModelSlotSpec, bool) {
	for _, s := range z8AFModelSlots {
		if s.Engine == "IPU" && s.Slot == slot {
			return cloneSlotSpec(s), true
		}
	}
	return AFModelSlotSpec{}, false
}

// LookupIPUSlotByMsgID looks up an IPU PCNNP slot by message ID (0x02BC..0x0302).
func LookupIPUSlotByMsgID(msgID uint32) (AFModelSlotSpec, bool) {
	for _, s := range z8AFModelSlots {
		if s.Engine == "IPU" && s.RPCOrMsgID == msgID {
			return cloneSlotSpec(s), true
		}
	}
	return AFModelSlotSpec{}, false
}

// LookupNP2KSlot looks up an NP2K slot 0..2 (M0/M1/M2).
func LookupNP2KSlot(slot uint8) (AFModelSlotSpec, bool) {
	for _, s := range z8AFModelSlots {
		if s.Engine == "NP2K" && s.Slot == slot {
			return cloneSlotSpec(s), true
		}
	}
	return AFModelSlotSpec{}, false
}

// LookupNP2KSlotByFuncID looks up an NP2K slot by RPC func_id (0x17, 0x1F, 0x20).
func LookupNP2KSlotByFuncID(funcID uint32) (AFModelSlotSpec, bool) {
	for _, s := range z8AFModelSlots {
		if s.Engine == "NP2K" && s.RPCOrMsgID == funcID {
			return cloneSlotSpec(s), true
		}
	}
	return AFModelSlotSpec{}, false
}

func cloneSlotSpec(s AFModelSlotSpec) AFModelSlotSpec {
	cp := s
	if len(s.OutputTensors) > 0 {
		cp.OutputTensors = append([]ZMDTensor(nil), s.OutputTensors...)
	}
	return cp
}

// LookupAFModelSlotByName resolves a human-friendly slot token (e.g. "744",
// "0x02e8", "bird", "ipu:6", "m1", "auto-veh", "0x20", "m2", "760") to its
// frozen Z 8 v3.12 slot metadata. Note: Slot 5 (760) resolves with Blocked=true
// so callers can emit the explicit metering/WB safety rejection.
func LookupAFModelSlotByName(token string) (AFModelSlotSpec, error) {
	tok := strings.ToLower(strings.TrimSpace(token))
	tok = strings.ReplaceAll(tok, "_", "-")
	switch tok {
	case "0", "700", "0x2bc", "0x02bc", "people", "ipu:0", "slot0", "s0":
		s, _ := LookupIPUSlot(0)
		return s, nil
	case "1", "710", "0x2c6", "0x02c6", "eye32", "eye", "ipu:1", "slot1", "s1":
		s, _ := LookupIPUSlot(1)
		return s, nil
	case "2", "720", "0x2d0", "0x02d0", "roll32", "roll", "ipu:2", "slot2", "s2":
		s, _ := LookupIPUSlot(2)
		return s, nil
	case "3", "740", "0x2e4", "0x02e4", "animal", "ipu:3", "slot3", "s3":
		s, _ := LookupIPUSlot(3)
		return s, nil
	case "4", "750", "0x2ee", "0x02ee", "vehicle", "veh", "ipu:4", "slot4", "s4":
		s, _ := LookupIPUSlot(4)
		return s, nil
	case "5", "760", "0x2f8", "0x02f8", "scene", "ae", "awb", "adl", "ipu:5", "slot5", "s5":
		s, _ := LookupIPUSlot(5)
		return s, nil
	case "6", "744", "0x2e8", "0x02e8", "bird", "ipu:6", "slot6", "s6":
		s, _ := LookupIPUSlot(6)
		return s, nil
	case "7", "754", "0x2f2", "0x02f2", "airplane", "plane", "ipu:7", "slot7", "s7":
		s, _ := LookupIPUSlot(7)
		return s, nil
	case "8", "770", "0x302", "0x0302", "sandbox", "sandbox8", "aux", "ipu:8", "slot8", "s8":
		s, _ := LookupIPUSlot(8)
		return s, nil
	case "m0", "np2k:0", "0x17", "0x0017", "custom-m0":
		s, _ := LookupNP2KSlot(0)
		return s, nil
	case "m1", "np2k:1", "0x20", "0x0020", "auto-veh", "auto-vehicle", "qdata-veh":
		s, _ := LookupNP2KSlot(1)
		return s, nil
	case "m2", "np2k:2", "0x1f", "0x001f", "auto-ani", "auto-animal", "qdata-ani":
		s, _ := LookupNP2KSlot(2)
		return s, nil
	}
	if v, err := strconv.ParseUint(tok, 0, 32); err == nil {
		if s, ok := LookupIPUSlotByMsgID(uint32(v)); ok {
			return s, nil
		}
		if s, ok := LookupNP2KSlotByFuncID(uint32(v)); ok {
			return s, nil
		}
	}
	return AFModelSlotSpec{}, fmt.Errorf("unknown Z 8 v3.12 AF model slot %q (run 'nknopen z8 model slots')", token)
}

// IsIPUCoproc reports whether coproc targets the Nikon IPU / CvAcc engine.
func IsIPUCoproc(coproc uint16) bool {
	return coproc == ZMDCoprocIPUPCNNPCmd || coproc == ZMDCoprocIPUPCNNPFull
}

// IsNP2KCoproc reports whether coproc targets DSP #2 / NeuPro-S NP2K.
func IsNP2KCoproc(coproc uint16) bool {
	return coproc == ZMDCoprocNP2KCDNNFull ||
		coproc == ZMDCoprocNP2KCDNNWtPatch ||
		coproc == ZMDCoprocNP2KCustomS0
}

// CheckSlot5Lockout unconditionally rejects IPU Slot 5 (0x02F8 / 760 Scene AE/AWB/ADL).
func CheckSlot5Lockout(coproc uint16, slot uint8, rpcOrMsgID uint32) error {
	if IsIPUCoproc(coproc) && (slot == AFModelIPUBlockedSlot || rpcOrMsgID == AFModelIPUBlockedMsgID) {
		return fmt.Errorf("%s", slot5LockoutErrorMsg)
	}
	if coproc == ZMDCoprocNone && (slot == AFModelIPUBlockedSlot && rpcOrMsgID == AFModelIPUBlockedMsgID) {
		return fmt.Errorf("%s", slot5LockoutErrorMsg)
	}
	return nil
}

// ZMDCoprocName returns the canonical name for enum nkn_zmd_coproc.
func ZMDCoprocName(c uint16) string {
	switch c {
	case ZMDCoprocIPUPCNNPCmd:
		return "IPU_PCNNP_CMD"
	case ZMDCoprocIPUPCNNPFull:
		return "IPU_PCNNP_FULL"
	case ZMDCoprocNP2KCDNNFull:
		return "NP2K_CDNN_FULL"
	case ZMDCoprocNP2KCDNNWtPatch:
		return "NP2K_CDNN_WTPATCH"
	case ZMDCoprocNP2KCustomS0:
		return "NP2K_CUSTOM_S0"
	case ZMDCoprocARM64NEON:
		return "ARM64_NEON"
	default:
		return fmt.Sprintf("UNKNOWN_%d", c)
	}
}

// ParseZMDCoproc parses a coprocessor enum string.
func ParseZMDCoproc(s string) (uint16, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "IPU_PCNNP_CMD", "PCNNP_CMD", "CMD":
		return ZMDCoprocIPUPCNNPCmd, nil
	case "IPU_PCNNP_FULL", "PCNNP_FULL", "FULL":
		return ZMDCoprocIPUPCNNPFull, nil
	case "NP2K_CDNN_FULL", "NP2K", "XM6NEUPRO", "QDATA":
		return ZMDCoprocNP2KCDNNFull, nil
	case "NP2K_CDNN_WTPATCH", "WTPATCH":
		return ZMDCoprocNP2KCDNNWtPatch, nil
	case "NP2K_CUSTOM_S0", "CUSTOM_S0":
		return ZMDCoprocNP2KCustomS0, nil
	case "ARM64_NEON", "NEON":
		return ZMDCoprocARM64NEON, nil
	default:
		return 0, fmt.Errorf("unknown ZMD coprocessor %q (want IPU_PCNNP_CMD|IPU_PCNNP_FULL|NP2K_CDNN_FULL)", s)
	}
}

// ZMDSubjectName returns the canonical name for enum nkn_zmd_subject.
func ZMDSubjectName(cat uint8) string {
	switch cat {
	case ZMDSubjPeople:
		return "PEOPLE"
	case ZMDSubjEye32:
		return "EYE32"
	case ZMDSubjRoll32:
		return "ROLL32"
	case ZMDSubjAnimal:
		return "ANIMAL"
	case ZMDSubjVehicle:
		return "VEHICLE"
	case ZMDSubjBird:
		return "BIRD"
	case ZMDSubjAirplane:
		return "AIRPLANE"
	case ZMDSubjSandbox8:
		return "SANDBOX8"
	case ZMDSubjAutoVeh:
		return "AUTO_VEH"
	case ZMDSubjAutoAni:
		return "AUTO_ANI"
	case ZMDSubjCustomM0:
		return "CUSTOM_M0"
	default:
		return fmt.Sprintf("SUBJ_%d", cat)
	}
}

// ZMDDtypeName returns the canonical tensor dtype name.
func ZMDDtypeName(dt uint8) string {
	switch dt {
	case ZMDDtypeFP16:
		return "FP16"
	case ZMDDtypeU8:
		return "U8"
	case ZMDDtypeINT16:
		return "INT16"
	case ZMDDtypeINT8:
		return "INT8"
	case ZMDDtypeFP32:
		return "FP32"
	default:
		return fmt.Sprintf("DTYPE_%d", dt)
	}
}

// ParseZMDDtype parses a tensor dtype name.
func ParseZMDDtype(s string) (uint8, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "FP16", "FLOAT16":
		return ZMDDtypeFP16, nil
	case "U8", "UINT8":
		return ZMDDtypeU8, nil
	case "INT16", "I16", "S16":
		return ZMDDtypeINT16, nil
	case "INT8", "I8", "S8":
		return ZMDDtypeINT8, nil
	case "FP32", "FLOAT32":
		return ZMDDtypeFP32, nil
	default:
		return 0, fmt.Errorf("unknown tensor dtype %q (want FP16|U8|INT16|INT8|FP32)", s)
	}
}

// ---------------- Community Z8M1 64-byte Wrapper Parser ----------------

// Z8M1Header describes a verified community 64-byte "Z8M1" wrapper.
type Z8M1Header struct {
	Magic                uint32 `json:"magic"`
	Version              uint32 `json:"version"`
	TargetID             uint32 `json:"target_id"`
	Flags                uint32 `json:"flags"`
	PayloadSize          uint32 `json:"payload_size"`
	PayloadCRC32         uint32 `json:"payload_crc32"`
	PayloadCRC32Hex      string `json:"payload_crc32_hex"`
	ComputedPayloadCRC32 uint32 `json:"computed_payload_crc32"`
	InnerMagic           uint32 `json:"inner_magic"`
	BodyOffsetOrFlags    uint32 `json:"body_offset_or_flags"`
	JobIDOrRev           uint32 `json:"job_id_or_rev"`
	HeaderCRC32          uint32 `json:"header_crc32"`
	HeaderCRC32Hex       string `json:"header_crc32_hex"`
	ComputedHeaderCRC32  uint32 `json:"computed_header_crc32"`
	TargetSlot           uint8  `json:"target_slot"`
	TargetMsgID          uint32 `json:"target_msg_id"`
	TargetName           string `json:"target_name"`
}

// IsZ8M1 reports whether raw begins with the 4-byte LE magic "Z8M1".
func IsZ8M1(raw []byte) bool {
	return len(raw) >= 4 && binary.LittleEndian.Uint32(raw[0:4]) == Z8M1Magic
}

// BuildZ8M1 wraps a raw payload in a valid 64-byte community "Z8M1" v1 container
// with IEEE CRC-32 for both payload ([64..]) and header ([0..0x3B]).
func BuildZ8M1(targetID, bodyOffsetOrFlags, jobIDOrRev uint32, payload []byte) []byte {
	out := make([]byte, Z8M1HeaderSize+len(payload))
	le := binary.LittleEndian
	le.PutUint32(out[0x00:0x04], Z8M1Magic)
	le.PutUint32(out[0x04:0x08], Z8M1Version)
	le.PutUint32(out[0x08:0x0C], targetID)
	le.PutUint32(out[0x0C:0x10], 0)
	le.PutUint32(out[0x10:0x14], uint32(len(payload)))
	le.PutUint32(out[0x14:0x18], crc32.ChecksumIEEE(payload))
	le.PutUint32(out[0x18:0x1C], 0)
	le.PutUint32(out[0x1C:0x20], bodyOffsetOrFlags)
	le.PutUint32(out[0x20:0x24], jobIDOrRev)
	le.PutUint32(out[0x3C:0x40], crc32.ChecksumIEEE(out[0x00:0x3C]))
	copy(out[Z8M1HeaderSize:], payload)
	return out
}

// MapZ8M1TargetID maps verified community Z8M1 target_id values onto Z 8 v3.12 IPU slots.
func MapZ8M1TargetID(targetID uint32) (AFModelSlotSpec, error) {
	switch targetID {
	case 0:
		s, _ := LookupIPUSlot(6) // Bird 744 (0x02E8)
		return s, nil
	case 4:
		s, _ := LookupIPUSlot(7) // Airplane 754 (0x02F2)
		return s, nil
	case 5:
		s, _ := LookupIPUSlot(0) // People 700 (0x02BC)
		return s, nil
	case 6:
		s, _ := LookupIPUSlot(3) // Animal 740 (0x02E4)
		return s, nil
	case 7:
		s, _ := LookupIPUSlot(4) // Vehicle 750 (0x02EE)
		return s, nil
	case 1:
		return AFModelSlotSpec{}, fmt.Errorf("Z8M1 target_id=1 (FaceNP / Z8NP) requires a custom NP2K Slot-0 runtime shim, not a drop-in IPU PCNNP replacement")
	case 8:
		return AFModelSlotSpec{}, fmt.Errorf("Z8M1 target_id=8 (BirdNP / Z8BN) requires a custom NP2K Slot-0 runtime shim, not a drop-in IPU PCNNP replacement")
	default:
		return AFModelSlotSpec{}, fmt.Errorf("unsupported Z8M1 target_id=%d (supported drop-in IPU targets: 0=Bird744, 4=Airplane754, 5=People700, 6=Animal740, 7=Vehicle750)", targetID)
	}
}

// ParseZ8M1 verifies a 64-byte community Z8M1 container (magic, version,
// header_crc32 over [0..0x3B], payload_crc32 over [64..], target mapping, and
// inner_magic) and returns the parsed header plus stripped raw PCNNP cmd payload.
func ParseZ8M1(raw []byte) (*Z8M1Header, []byte, error) {
	if len(raw) < Z8M1HeaderSize {
		return nil, nil, fmt.Errorf("Z8M1 file too short: %d B < %d B header", len(raw), Z8M1HeaderSize)
	}
	le := binary.LittleEndian
	hdr := &Z8M1Header{
		Magic:             le.Uint32(raw[0x00:0x04]),
		Version:           le.Uint32(raw[0x04:0x08]),
		TargetID:          le.Uint32(raw[0x08:0x0C]),
		Flags:             le.Uint32(raw[0x0C:0x10]),
		PayloadSize:       le.Uint32(raw[0x10:0x14]),
		PayloadCRC32:      le.Uint32(raw[0x14:0x18]),
		InnerMagic:        le.Uint32(raw[0x18:0x1C]),
		BodyOffsetOrFlags: le.Uint32(raw[0x1C:0x20]),
		JobIDOrRev:        le.Uint32(raw[0x20:0x24]),
		HeaderCRC32:       le.Uint32(raw[0x3C:0x40]),
	}
	hdr.PayloadCRC32Hex = fmt.Sprintf("0x%08x", hdr.PayloadCRC32)
	hdr.HeaderCRC32Hex = fmt.Sprintf("0x%08x", hdr.HeaderCRC32)
	if hdr.Magic != Z8M1Magic {
		return nil, nil, fmt.Errorf("Z8M1 bad magic 0x%08x (want 0x%08x \"Z8M1\")", hdr.Magic, Z8M1Magic)
	}
	if hdr.Version != Z8M1Version {
		return nil, nil, fmt.Errorf("Z8M1 unsupported version %d (want %d)", hdr.Version, Z8M1Version)
	}
	hdr.ComputedHeaderCRC32 = crc32.ChecksumIEEE(raw[0x00:0x3C])
	if hdr.ComputedHeaderCRC32 != hdr.HeaderCRC32 {
		return hdr, nil, fmt.Errorf("Z8M1 header_crc32 mismatch: got 0x%08x want 0x%08x", hdr.ComputedHeaderCRC32, hdr.HeaderCRC32)
	}
	if hdr.JobIDOrRev == AFModelIPUBlockedMsgID {
		return hdr, nil, fmt.Errorf("%s", slot5LockoutErrorMsg)
	}
	if uint64(Z8M1HeaderSize)+uint64(hdr.PayloadSize) != uint64(len(raw)) {
		return hdr, nil, fmt.Errorf("Z8M1 length mismatch: 64 + payload_size(0x%x) != file_len(0x%x)", hdr.PayloadSize, len(raw))
	}
	payload := raw[Z8M1HeaderSize:]
	hdr.ComputedPayloadCRC32 = crc32.ChecksumIEEE(payload)
	if hdr.ComputedPayloadCRC32 != hdr.PayloadCRC32 {
		return hdr, nil, fmt.Errorf("Z8M1 payload_crc32 mismatch: got 0x%08x want 0x%08x", hdr.ComputedPayloadCRC32, hdr.PayloadCRC32)
	}
	if hdr.InnerMagic == Z8BNMagic || hdr.InnerMagic == Z8NPMagic {
		return hdr, nil, fmt.Errorf("Z8M1 inner_magic %q (0x%08x) is a non-drop-in NP2K custom shim, not an IPU PCNNP cmd stream", formatMagicASCII(hdr.InnerMagic), hdr.InnerMagic)
	}
	if hdr.InnerMagic != 0 {
		return hdr, nil, fmt.Errorf("Z8M1 unexpected inner_magic 0x%08x (want 0 for raw PCNNP cmd stream)", hdr.InnerMagic)
	}
	if hdr.PayloadSize < 4 || (hdr.PayloadSize&1) != 0 {
		return hdr, nil, fmt.Errorf("Z8M1 payload_size %d must be even and >= 4", hdr.PayloadSize)
	}
	slot, err := MapZ8M1TargetID(hdr.TargetID)
	if err != nil {
		return hdr, nil, err
	}
	if slot.Blocked {
		return hdr, nil, fmt.Errorf("%s", slot5LockoutErrorMsg)
	}
	if hdr.BodyOffsetOrFlags != 0 && hdr.BodyOffsetOrFlags != slot.CmdOff {
		return hdr, nil, fmt.Errorf("Z8M1 body_offset 0x%x does not match Z 8 v3.12 Slot %d (%s) stock cmd_off 0x%x",
			hdr.BodyOffsetOrFlags, slot.Slot, slot.Alias, slot.CmdOff)
	}
	if hdr.TargetID != 0 && hdr.JobIDOrRev != 0 && hdr.JobIDOrRev != slot.RPCOrMsgID {
		return hdr, nil, fmt.Errorf("Z8M1 job_id 0x%04x does not match Z 8 v3.12 Slot %d (%s) msg_id 0x%04x",
			hdr.JobIDOrRev, slot.Slot, slot.Alias, slot.RPCOrMsgID)
	}
	firstOp := le.Uint16(payload[0:2])
	lastOp := le.Uint16(payload[len(payload)-2:])
	if firstOp != PCNNPCmdStartOp || lastOp != PCNNPCmdHaltOp {
		return hdr, nil, fmt.Errorf("Z8M1 PCNNP cmd stream markers invalid: first=0x%04x (want 0x4080), last=0x%04x (want 0x0000)", firstOp, lastOp)
	}
	hdr.TargetSlot = slot.Slot
	hdr.TargetMsgID = slot.RPCOrMsgID
	hdr.TargetName = slot.Name
	return hdr, payload, nil
}

// ---------------- Raw XM6NeuPro (CdnnQdata v2.2022) Parser ----------------

// XM6NeuProClusterInfo summarizes one Section 2 0x5AA5A55A NeuPro-S hardware cluster.
type XM6NeuProClusterInfo struct {
	Index         int    `json:"index"`
	S2Offset      uint32 `json:"s2_offset"`
	FileOffset    uint32 `json:"file_offset"`
	FormatVer     uint32 `json:"format_ver"`
	NumLayers     uint32 `json:"num_layers"`
	TotalSize     uint32 `json:"total_size"`
	RuntimeBaseVA uint32 `json:"runtime_base_va"`
	PrecisionBits uint32 `json:"precision_bits"`
}

// XM6NeuProInfo summarizes a parsed CEVA CDNN v2.2022 XM6NeuPro QDATA binary.
type XM6NeuProInfo struct {
	Target            string                 `json:"target"`
	GeneratorMajor    uint32                 `json:"generator_major"`
	GeneratorMinor    uint32                 `json:"generator_minor"`
	NetworkName       string                 `json:"network_name,omitempty"`
	TotalBytes        int                    `json:"total_bytes"`
	Section1Bytes     uint32                 `json:"section1_bytes"`
	Section2Bytes     uint32                 `json:"section2_bytes"`
	ExactSizeMatch    bool                   `json:"exact_size_match"`
	Clusters          []XM6NeuProClusterInfo `json:"clusters"`
	TotalNeuProLayers uint32                 `json:"total_neupro_layers"`
	AllUnrelocated    bool                   `json:"all_unrelocated"`
	InferredSlot      uint8                  `json:"inferred_slot"` // 0=unknown, 1=M1 Vehicle, 2=M2 Animal
}

// IsXM6NeuPro reports whether raw starts with 0x00000009 + "XM6NeuPro".
func IsXM6NeuPro(raw []byte) bool {
	if len(raw) < 0x50 {
		return false
	}
	if binary.LittleEndian.Uint32(raw[0:4]) != uint32(len(XM6NeuProTargetName)) {
		return false
	}
	return string(raw[4:4+len(XM6NeuProTargetName)]) == XM6NeuProTargetName
}

// ParseXM6NeuPro parses and validates an unrelocated CEVA CDNN XM6NeuPro QDATA blob.
func ParseXM6NeuPro(raw []byte) (*XM6NeuProInfo, error) {
	if len(raw) < 0x80 {
		return nil, fmt.Errorf("XM6NeuPro blob too small: %d B < 128 B", len(raw))
	}
	le := binary.LittleEndian
	tlen := le.Uint32(raw[0x00:0x04])
	if tlen != uint32(len(XM6NeuProTargetName)) || string(raw[0x04:0x04+tlen]) != XM6NeuProTargetName {
		return nil, fmt.Errorf("XM6NeuPro invalid header magic/target (tlen=%d)", tlen)
	}
	s1Sz := le.Uint32(raw[0x40:0x44])
	s2Sz := le.Uint32(raw[0x44:0x48])
	genMaj := le.Uint32(raw[0x48:0x4C])
	genMin := le.Uint32(raw[0x4C:0x50])
	exactMatch := (uint64(0x40) + uint64(s1Sz) + uint64(s2Sz)) == uint64(len(raw))
	if !exactMatch {
		return nil, fmt.Errorf("XM6NeuPro size mismatch: 0x40 + s1(0x%x) + s2(0x%x) = 0x%x != len(0x%x)",
			s1Sz, s2Sz, uint64(0x40)+uint64(s1Sz)+uint64(s2Sz), len(raw))
	}
	netName := ""
	if len(raw) >= 0x54 {
		nlen := le.Uint32(raw[0x50:0x54])
		if nlen > 0 && nlen <= 64 && 0x54+int(nlen) <= len(raw) {
			netName = decodeCStrASCII(raw[0x54 : 0x54+int(nlen)])
		}
	}

	s2Base := uint32(0x40) + s1Sz
	s2 := raw[s2Base : s2Base+s2Sz]
	magicPat := make([]byte, 4)
	le.PutUint32(magicPat, XM6NeuProClusterMagic)

	var clusters []XM6NeuProClusterInfo
	var totalLayers uint32
	allUnrelocated := true
	pos := 0
	for pos < len(s2) {
		idx := bytes.Index(s2[pos:], magicPat)
		if idx < 0 {
			break
		}
		mIdx := pos + idx
		if mIdx < 0x3C || mIdx-0x3C+0x50 > len(s2) {
			pos = mIdx + 4
			continue
		}
		cOff := mIdx - 0x3C
		ver := le.Uint32(s2[cOff : cOff+4])
		nLayers := le.Uint32(s2[cOff+0x08 : cOff+0x0C])
		cTotalSz := le.Uint32(s2[cOff+0x34 : cOff+0x38])
		rtBaseVA := le.Uint32(s2[cOff+0x38 : cOff+0x3C])
		prec := le.Uint32(s2[cOff+0x44 : cOff+0x48])
		if nLayers == 0 || nLayers > 64 || cTotalSz < 0x50 || uint64(cOff)+uint64(cTotalSz) > uint64(len(s2))+64 {
			pos = mIdx + 4
			continue
		}
		if rtBaseVA != 0 {
			allUnrelocated = false
		}
		clusters = append(clusters, XM6NeuProClusterInfo{
			Index:         len(clusters),
			S2Offset:      uint32(cOff),
			FileOffset:    s2Base + uint32(cOff),
			FormatVer:     ver,
			NumLayers:     nLayers,
			TotalSize:     cTotalSz,
			RuntimeBaseVA: rtBaseVA,
			PrecisionBits: prec,
		})
		totalLayers += nLayers
		nextPos := cOff + int(cTotalSz)
		if nextPos <= mIdx {
			nextPos = mIdx + 4
		}
		pos = nextPos
	}

	info := &XM6NeuProInfo{
		Target:            XM6NeuProTargetName,
		GeneratorMajor:    genMaj,
		GeneratorMinor:    genMin,
		NetworkName:       netName,
		TotalBytes:        len(raw),
		Section1Bytes:     s1Sz,
		Section2Bytes:     s2Sz,
		ExactSizeMatch:    exactMatch,
		Clusters:          clusters,
		TotalNeuProLayers: totalLayers,
		AllUnrelocated:    allUnrelocated,
	}
	switch uint32(len(raw)) {
	case 0x0FE9B0:
		info.InferredSlot = 1 // M1 Auto Vehicle (0x0020)
	case 0x108770:
		info.InferredSlot = 2 // M2 Auto Animal (0x001F)
	}
	if len(clusters) != 3 {
		return info, fmt.Errorf("XM6NeuPro expected 3 Section-2 0x5AA5A55A clusters, found %d", len(clusters))
	}
	if !allUnrelocated {
		return info, fmt.Errorf("XM6NeuPro blob is already relocated (non-zero runtime_base_va in cluster header); refuse to pack/load live-relocated buffer to prevent double-relocation by NP2K 0x1D")
	}
	return info, nil
}

// ---------------- Raw Full PCNNP v2.1 Container Parser ----------------

// PCNNPFullInfo summarizes a standalone PCNNP v2.1 container.
type PCNNPFullInfo struct {
	VersionMajor  uint8       `json:"version_major"`
	VersionMinor  uint8       `json:"version_minor"`
	HdrSize       uint32      `json:"hdr_size"`
	WorkBufSize   uint32      `json:"work_buf_size"`
	CmdOffset     uint64      `json:"cmd_offset"`
	CmdSize       uint64      `json:"cmd_size"`
	BlobSize      uint64      `json:"blob_size"`
	ExtWeightSize uint64      `json:"ext_weight_size"`
	Inputs        []ZMDTensor `json:"inputs"`
	Outputs       []ZMDTensor `json:"outputs"`
	CmdFirstWord  uint16      `json:"cmd_first_word"`
	CmdLastWord   uint16      `json:"cmd_last_word"`
}

// IsPCNNPFull reports whether raw begins with "PCNNP\0\0\0".
func IsPCNNPFull(raw []byte) bool {
	return len(raw) >= 0x48 && bytes.Equal(raw[:8], []byte{'P', 'C', 'N', 'N', 'P', 0, 0, 0})
}

// ParsePCNNPFull parses and validates a full PCNNP v2.1 binary container.
func ParsePCNNPFull(raw []byte) (*PCNNPFullInfo, error) {
	if !IsPCNNPFull(raw) {
		return nil, fmt.Errorf("not a PCNNP v2.1 container (missing \"PCNNP\\0\\0\\0\" magic)")
	}
	le := binary.LittleEndian
	hdrSz := le.Uint32(raw[0x08:0x0C])
	verMin := raw[0x10]
	verMaj := raw[0x11]
	workBufSz := le.Uint32(raw[0x14:0x18])
	cmdOff := le.Uint64(raw[0x18:0x20])
	cmdSz := le.Uint64(raw[0x20:0x28])
	blobSz := le.Uint64(raw[0x28:0x30])
	extWtSz := le.Uint64(raw[0x30:0x38])
	nIn := le.Uint32(raw[0x40:0x44])
	nOut := le.Uint32(raw[0x44:0x48])

	if verMaj != 2 || verMin != 1 {
		return nil, fmt.Errorf("PCNNP unsupported version %d.%d (want 2.1)", verMaj, verMin)
	}
	if hdrSz < 0x48 || uint64(hdrSz)+uint64(nIn+nOut)*0x20 > uint64(len(raw)) {
		return nil, fmt.Errorf("PCNNP invalid hdr_size=0x%x or tensor count (%d+%d)", hdrSz, nIn, nOut)
	}
	if blobSz+extWtSz != uint64(len(raw)) {
		return nil, fmt.Errorf("PCNNP size mismatch: blob(0x%x) + ext(0x%x) != len(0x%x)", blobSz, extWtSz, len(raw))
	}
	if cmdSz < 4 || (cmdSz&1) != 0 || cmdOff+cmdSz > uint64(len(raw)) {
		return nil, fmt.Errorf("PCNNP invalid cmd span off=0x%x sz=0x%x for len=0x%x", cmdOff, cmdSz, len(raw))
	}
	firstOp := le.Uint16(raw[cmdOff : cmdOff+2])
	lastOp := le.Uint16(raw[cmdOff+cmdSz-2 : cmdOff+cmdSz])
	if firstOp != PCNNPCmdStartOp || lastOp != PCNNPCmdHaltOp {
		return nil, fmt.Errorf("PCNNP cmd stream markers invalid: first=0x%04x (want 0x4080), last=0x%04x (want 0x0000)", firstOp, lastOp)
	}

	info := &PCNNPFullInfo{
		VersionMajor:  verMaj,
		VersionMinor:  verMin,
		HdrSize:       hdrSz,
		WorkBufSize:   workBufSz,
		CmdOffset:     cmdOff,
		CmdSize:       cmdSz,
		BlobSize:      blobSz,
		ExtWeightSize: extWtSz,
		CmdFirstWord:  firstOp,
		CmdLastWord:   lastOp,
	}
	for i := uint32(0); i < nIn+nOut; i++ {
		toff := uint64(hdrSz) + uint64(i)*0x20
		boff := le.Uint32(raw[toff+0x04 : toff+0x08])
		w := le.Uint32(raw[toff+0x08 : toff+0x0C])
		h := le.Uint32(raw[toff+0x0C : toff+0x10])
		c := le.Uint32(raw[toff+0x10 : toff+0x14])
		dt := uint8(le.Uint32(raw[toff+0x1C : toff+0x20]))
		td := ZMDTensor{
			Width: uint16(w), Height: uint16(h), Channels: uint16(c),
			DType: dt, DTypeStr: ZMDDtypeName(dt), BufOff: boff,
		}
		if i < nIn {
			info.Inputs = append(info.Inputs, td)
		} else {
			info.Outputs = append(info.Outputs, td)
		}
	}
	return info, nil
}

// ---------------- "ZMD1" v1 Binary Header & Validation ----------------

// ZMDHeader mirrors nkn_zmd_hdr_t (256 bytes LE, mod_af_model.h) byte-for-byte.
type ZMDHeader struct {
	Magic           uint32       `json:"magic"`
	MagicASCII      string       `json:"magic_ascii"`
	FormatVer       uint16       `json:"format_ver"`
	HdrSize         uint16       `json:"hdr_size"`
	TargetCamID     uint32       `json:"target_cam_id"`
	TargetCamIDHex  string       `json:"target_cam_id_hex"`
	TargetFWVer     uint32       `json:"target_fw_ver"`
	TargetFWVerHex  string       `json:"target_fw_ver_hex"`
	CoprocKind      uint16       `json:"coproc_kind"`
	CoprocName      string       `json:"coproc_name"`
	TargetSlot      uint8        `json:"target_slot"`
	SubjectCat      uint8        `json:"subject_cat"`
	SubjectName     string       `json:"subject_name"`
	RPCOrMsgID      uint32       `json:"rpc_or_msg_id"`
	RPCOrMsgIDHex   string       `json:"rpc_or_msg_id_hex"`
	Flags           uint32       `json:"flags"`
	CompatHash32    uint32       `json:"compat_hash32"`
	CompatHash32Hex string       `json:"compat_hash32_hex"`
	PayloadOffset   uint32       `json:"payload_offset"`
	PayloadSize     uint32       `json:"payload_size"`
	DstSubOffset    uint32       `json:"dst_sub_offset"`
	MaxSlotCap      uint32       `json:"max_slot_cap"`
	WorkBufReq      uint32       `json:"work_buf_req"`
	PayloadCRC32    uint32       `json:"payload_crc32"`
	PayloadCRC32Hex string       `json:"payload_crc32_hex"`
	SrcZ8M1CRC32    uint32       `json:"src_z8m1_crc32,omitempty"`
	SrcZ8M1CRC32Hex string       `json:"src_z8m1_crc32_hex,omitempty"`
	MaxInferUs      uint32       `json:"max_infer_us"`
	NumInputs       uint8        `json:"num_inputs"`
	NumOutputs      uint8        `json:"num_outputs"`
	InputColorSpace uint8        `json:"input_color_space"`
	QuantScheme     uint8        `json:"quant_scheme"`
	InputScaleF32   uint32       `json:"input_scale_f32_bits"`
	InputScaleFloat float32      `json:"input_scale"`
	InputZeroPoint  int32        `json:"input_zero_point"`
	LeakySlopeQ412  uint32       `json:"leaky_slope_q4_12"`
	NumClasses      uint16       `json:"num_classes"`
	NumAnchors      uint16       `json:"num_anchors"`
	InTensor        ZMDTensor    `json:"input_tensor"`
	OutTensors      [4]ZMDTensor `json:"output_tensors"`
	DisplayName     string       `json:"display_name"`
	ShortTag        string       `json:"short_tag"`
	Author          string       `json:"author,omitempty"`
	ModelVer        string       `json:"model_ver,omitempty"`
	NP2KEffTh       [10]uint16   `json:"np2k_eff_th,omitempty"`
	RollbackPolicy  uint8        `json:"rollback_policy"`
	HeaderCRC32     uint32       `json:"header_crc32"`
	HeaderCRC32Hex  string       `json:"header_crc32_hex"`
}

// ZMDInfo summarizes a parsed and validated ".ZMD" v1 package.
type ZMDInfo struct {
	Path                  string          `json:"path,omitempty"`
	FileSize              int64           `json:"file_size"`
	Header                ZMDHeader       `json:"header"`
	Engine                string          `json:"engine,omitempty"`
	SlotAlias             string          `json:"slot_alias,omitempty"`
	SlotName              string          `json:"slot_name,omitempty"`
	TargetSUBPPA          uint64          `json:"target_subp_pa,omitempty"`
	TargetSUBPPAHex       string          `json:"target_subp_pa_hex,omitempty"`
	ComputedHeaderCRC32   uint32          `json:"computed_header_crc32"`
	ComputedHeaderCRCHex  string          `json:"computed_header_crc32_hex"`
	HeaderCRCMatch        bool            `json:"header_crc_match"`
	ComputedPayloadCRC32  uint32          `json:"computed_payload_crc32"`
	ComputedPayloadCRCHex string          `json:"computed_payload_crc32_hex"`
	PayloadCRCMatch       bool            `json:"payload_crc_match"`
	NeuPro                *XM6NeuProInfo  `json:"neupro,omitempty"`
	PCNNP                 *PCNNPFullInfo  `json:"pcnnp,omitempty"`
	Valid                 bool            `json:"valid"`
	Errors                []string        `json:"errors,omitempty"`
}

// IsZMD reports whether raw starts with the 4-byte LE magic "ZMD1".
func IsZMD(raw []byte) bool {
	return len(raw) >= 4 && binary.LittleEndian.Uint32(raw[0:4]) == ZMDMagic
}

func putZMDTensor(dst []byte, t ZMDTensor) {
	le := binary.LittleEndian
	le.PutUint16(dst[0x00:0x02], t.Width)
	le.PutUint16(dst[0x02:0x04], t.Height)
	le.PutUint16(dst[0x04:0x06], t.Channels)
	dst[0x06] = t.DType
	dst[0x07] = t.Layout
	le.PutUint32(dst[0x08:0x0C], t.BufOff)
}

func getZMDTensor(src []byte) ZMDTensor {
	le := binary.LittleEndian
	dt := src[0x06]
	return ZMDTensor{
		Width:    le.Uint16(src[0x00:0x02]),
		Height:   le.Uint16(src[0x02:0x04]),
		Channels: le.Uint16(src[0x04:0x06]),
		DType:    dt,
		DTypeStr: ZMDDtypeName(dt),
		Layout:   src[0x07],
		BufOff:   le.Uint32(src[0x08:0x0C]),
	}
}

func copyASCIIField(dst []byte, s string) {
	if len(dst) == 0 {
		return
	}
	maxN := len(dst) - 1 // always preserve trailing NUL
	var cleaned []byte
	for i := 0; i < len(s) && len(cleaned) < maxN; i++ {
		ch := s[i]
		if ch >= 0x20 && ch < 0x7f {
			cleaned = append(cleaned, ch)
		}
	}
	copy(dst, cleaned)
}

// EncodeZMDHeader serializes h into a 256-byte LE buffer and stamps header_crc32 at +0xFC.
func EncodeZMDHeader(h ZMDHeader) []byte {
	buf := make([]byte, ZMDHeaderSize)
	le := binary.LittleEndian

	le.PutUint32(buf[0x00:0x04], h.Magic)
	le.PutUint16(buf[0x04:0x06], h.FormatVer)
	le.PutUint16(buf[0x06:0x08], h.HdrSize)
	le.PutUint32(buf[0x08:0x0C], h.TargetCamID)
	le.PutUint32(buf[0x0C:0x10], h.TargetFWVer)
	le.PutUint16(buf[0x10:0x12], h.CoprocKind)
	buf[0x12] = h.TargetSlot
	buf[0x13] = h.SubjectCat
	le.PutUint32(buf[0x14:0x18], h.RPCOrMsgID)
	le.PutUint32(buf[0x18:0x1C], h.Flags)
	le.PutUint32(buf[0x1C:0x20], h.CompatHash32)

	le.PutUint32(buf[0x20:0x24], h.PayloadOffset)
	le.PutUint32(buf[0x24:0x28], h.PayloadSize)
	le.PutUint32(buf[0x28:0x2C], h.DstSubOffset)
	le.PutUint32(buf[0x2C:0x30], h.MaxSlotCap)
	le.PutUint32(buf[0x30:0x34], h.WorkBufReq)
	le.PutUint32(buf[0x34:0x38], h.PayloadCRC32)
	le.PutUint32(buf[0x38:0x3C], h.SrcZ8M1CRC32)
	le.PutUint32(buf[0x3C:0x40], h.MaxInferUs)

	buf[0x40] = h.NumInputs
	buf[0x41] = h.NumOutputs
	buf[0x42] = h.InputColorSpace
	buf[0x43] = h.QuantScheme
	le.PutUint32(buf[0x44:0x48], h.InputScaleF32)
	le.PutUint32(buf[0x48:0x4C], uint32(h.InputZeroPoint))
	le.PutUint32(buf[0x4C:0x50], h.LeakySlopeQ412)
	le.PutUint16(buf[0x50:0x52], h.NumClasses)
	le.PutUint16(buf[0x52:0x54], h.NumAnchors)
	putZMDTensor(buf[0x54:0x60], h.InTensor)
	for i := 0; i < AFModelMaxOutputs; i++ {
		off := 0x60 + i*12
		putZMDTensor(buf[off:off+12], h.OutTensors[i])
	}

	copyASCIIField(buf[0x90:0xAC], h.DisplayName)
	copyASCIIField(buf[0xAC:0xB4], h.ShortTag)
	copyASCIIField(buf[0xB4:0xC8], h.Author)
	copyASCIIField(buf[0xC8:0xD8], h.ModelVer)
	for i := 0; i < AFModelNP2KThCount; i++ {
		le.PutUint16(buf[0xD8+i*2:0xDA+i*2], h.NP2KEffTh[i])
	}
	buf[0xEC] = h.RollbackPolicy

	hdrCRC := crc32.ChecksumIEEE(buf[0x00:0xFC])
	le.PutUint32(buf[0xFC:0x100], hdrCRC)
	return buf
}

// ParseZMD decodes a 256-byte "ZMD1" v1 package and evaluates all safety,
// integrity, Slot-5 lockout, capacity, and payload invariants.
func ParseZMD(raw []byte) (*ZMDInfo, error) {
	if len(raw) < ZMDHeaderSize {
		return nil, fmt.Errorf("ZMD container too short: %d B < %d B header", len(raw), ZMDHeaderSize)
	}
	le := binary.LittleEndian
	hdr := ZMDHeader{
		Magic:           le.Uint32(raw[0x00:0x04]),
		FormatVer:       le.Uint16(raw[0x04:0x06]),
		HdrSize:         le.Uint16(raw[0x06:0x08]),
		TargetCamID:     le.Uint32(raw[0x08:0x0C]),
		TargetFWVer:     le.Uint32(raw[0x0C:0x10]),
		CoprocKind:      le.Uint16(raw[0x10:0x12]),
		TargetSlot:      raw[0x12],
		SubjectCat:      raw[0x13],
		RPCOrMsgID:      le.Uint32(raw[0x14:0x18]),
		Flags:           le.Uint32(raw[0x18:0x1C]),
		CompatHash32:    le.Uint32(raw[0x1C:0x20]),
		PayloadOffset:   le.Uint32(raw[0x20:0x24]),
		PayloadSize:     le.Uint32(raw[0x24:0x28]),
		DstSubOffset:    le.Uint32(raw[0x28:0x2C]),
		MaxSlotCap:      le.Uint32(raw[0x2C:0x30]),
		WorkBufReq:      le.Uint32(raw[0x30:0x34]),
		PayloadCRC32:    le.Uint32(raw[0x34:0x38]),
		SrcZ8M1CRC32:    le.Uint32(raw[0x38:0x3C]),
		MaxInferUs:      le.Uint32(raw[0x3C:0x40]),
		NumInputs:       raw[0x40],
		NumOutputs:      raw[0x41],
		InputColorSpace: raw[0x42],
		QuantScheme:     raw[0x43],
		InputScaleF32:   le.Uint32(raw[0x44:0x48]),
		InputZeroPoint:  int32(le.Uint32(raw[0x48:0x4C])),
		LeakySlopeQ412:  le.Uint32(raw[0x4C:0x50]),
		NumClasses:      le.Uint16(raw[0x50:0x52]),
		NumAnchors:      le.Uint16(raw[0x52:0x54]),
		InTensor:        getZMDTensor(raw[0x54:0x60]),
		DisplayName:     decodeCStrASCII(raw[0x90:0xAC]),
		ShortTag:        decodeCStrASCII(raw[0xAC:0xB4]),
		Author:          decodeCStrASCII(raw[0xB4:0xC8]),
		ModelVer:        decodeCStrASCII(raw[0xC8:0xD8]),
		RollbackPolicy:  raw[0xEC],
		HeaderCRC32:     le.Uint32(raw[0xFC:0x100]),
	}
	for i := 0; i < AFModelMaxOutputs; i++ {
		off := 0x60 + i*12
		hdr.OutTensors[i] = getZMDTensor(raw[off : off+12])
	}
	for i := 0; i < AFModelNP2KThCount; i++ {
		hdr.NP2KEffTh[i] = le.Uint16(raw[0xD8+i*2 : 0xDA+i*2])
	}
	hdr.MagicASCII = formatMagicASCII(hdr.Magic)
	hdr.TargetCamIDHex = fmt.Sprintf("0x%04x", hdr.TargetCamID)
	hdr.TargetFWVerHex = fmt.Sprintf("0x%08x", hdr.TargetFWVer)
	hdr.CoprocName = ZMDCoprocName(hdr.CoprocKind)
	hdr.SubjectName = ZMDSubjectName(hdr.SubjectCat)
	hdr.RPCOrMsgIDHex = fmt.Sprintf("0x%04x", hdr.RPCOrMsgID)
	hdr.CompatHash32Hex = fmt.Sprintf("0x%08x", hdr.CompatHash32)
	hdr.PayloadCRC32Hex = fmt.Sprintf("0x%08x", hdr.PayloadCRC32)
	if hdr.SrcZ8M1CRC32 != 0 {
		hdr.SrcZ8M1CRC32Hex = fmt.Sprintf("0x%08x", hdr.SrcZ8M1CRC32)
	}
	hdr.InputScaleFloat = math.Float32frombits(hdr.InputScaleF32)
	hdr.HeaderCRC32Hex = fmt.Sprintf("0x%08x", hdr.HeaderCRC32)

	info := &ZMDInfo{
		FileSize:            int64(len(raw)),
		Header:              hdr,
		ComputedHeaderCRC32: crc32.ChecksumIEEE(raw[0x00:0xFC]),
	}
	info.ComputedHeaderCRCHex = fmt.Sprintf("0x%08x", info.ComputedHeaderCRC32)
	info.HeaderCRCMatch = info.ComputedHeaderCRC32 == hdr.HeaderCRC32

	addErr := func(format string, args ...any) {
		info.Errors = append(info.Errors, fmt.Sprintf(format, args...))
	}

	// Gate 1: Header magic, version, size, CRC-32.
	if hdr.Magic != ZMDMagic {
		addErr("bad magic 0x%08x (%q), want 0x%08x \"ZMD1\"", hdr.Magic, hdr.MagicASCII, ZMDMagic)
	}
	if hdr.FormatVer != ZMDVersion {
		addErr("unsupported format_ver %d, want %d", hdr.FormatVer, ZMDVersion)
	}
	if hdr.HdrSize != ZMDHeaderSize {
		addErr("invalid hdr_size %d, want %d", hdr.HdrSize, ZMDHeaderSize)
	}
	if !info.HeaderCRCMatch {
		addErr("header_crc32 mismatch: header=%s computed=%s", hdr.HeaderCRC32Hex, info.ComputedHeaderCRCHex)
	}

	// Gate 2: Camera & firmware pinning.
	if hdr.TargetCamID != ZMDCamZ8 {
		addErr("unsupported target_cam_id 0x%04x, want 0x%04x (Nikon Z 8)", hdr.TargetCamID, ZMDCamZ8)
	}
	if hdr.TargetFWVer != ZMDFwZ8312 {
		addErr("unsupported target_fw_ver 0x%08x, want 0x%08x (Z 8 v3.12.00)", hdr.TargetFWVer, ZMDFwZ8312)
	}

	// Gate 3: Hard Slot-5 AE/AWB/ADL lockout.
	if err := CheckSlot5Lockout(hdr.CoprocKind, hdr.TargetSlot, hdr.RPCOrMsgID); err != nil {
		addErr("%v", err)
	}

	// Gate 4: Exact frozen Z 8 v3.12 slot binding.
	var slot AFModelSlotSpec
	var slotOK bool
	switch {
	case IsIPUCoproc(hdr.CoprocKind):
		slot, slotOK = LookupIPUSlot(hdr.TargetSlot)
		if !slotOK {
			addErr("invalid IPU target_slot %d (valid: 0..4, 6..8; slot 5 hard-blocked)", hdr.TargetSlot)
		}
	case IsNP2KCoproc(hdr.CoprocKind):
		slot, slotOK = LookupNP2KSlot(hdr.TargetSlot)
		if !slotOK {
			addErr("invalid NP2K target_slot %d (valid: 0..2)", hdr.TargetSlot)
		}
	default:
		addErr("unsupported coproc_kind %d (%s)", hdr.CoprocKind, hdr.CoprocName)
	}

	if slotOK {
		info.Engine = slot.Engine
		info.SlotAlias = slot.Alias
		info.SlotName = slot.Name
		info.TargetSUBPPA = slot.SUBPPA
		info.TargetSUBPPAHex = slot.SUBPPAHex
		if slot.Blocked {
			// Guard against duplicate message if Gate 3 already emitted it.
			if len(info.Errors) == 0 || !strings.Contains(info.Errors[len(info.Errors)-1], "HARD-BLOCKED") {
				addErr("%s", slot5LockoutErrorMsg)
			}
		} else {
			if hdr.RPCOrMsgID != slot.RPCOrMsgID {
				addErr("rpc_or_msg_id 0x%04x does not match %s Slot %d (%s) expected 0x%04x",
					hdr.RPCOrMsgID, slot.Engine, slot.Slot, slot.Alias, slot.RPCOrMsgID)
			}
			if hdr.SubjectCat != slot.SubjectCat {
				addErr("subject_cat %d (%s) does not match %s Slot %d expected %d (%s)",
					hdr.SubjectCat, hdr.SubjectName, slot.Engine, slot.Slot, slot.SubjectCat, ZMDSubjectName(slot.SubjectCat))
			}
			if hdr.MaxSlotCap == 0 || hdr.MaxSlotCap > slot.MaxSlotCap {
				addErr("max_slot_cap 0x%x exceeds frozen %s Slot %d ceiling 0x%x",
					hdr.MaxSlotCap, slot.Engine, slot.Slot, slot.MaxSlotCap)
			}
			if hdr.CompatHash32 != 0 && hdr.CompatHash32 != slot.CompatHash32() {
				addErr("compat_hash32 0x%08x mismatch for %s Slot %d (want 0x%08x)",
					hdr.CompatHash32, slot.Engine, slot.Slot, slot.CompatHash32())
			}
			if hdr.NumOutputs > AFModelMaxOutputs {
				addErr("num_outputs %d exceeds max %d", hdr.NumOutputs, AFModelMaxOutputs)
			}
			if hdr.RollbackPolicy > ZMDRollbackQuarantine {
				addErr("invalid rollback_policy %d (want 0..%d)", hdr.RollbackPolicy, ZMDRollbackQuarantine)
			}
			if IsIPUCoproc(hdr.CoprocKind) && hdr.WorkBufReq > slot.WorkBufReq {
				addErr("work_buf_req 0x%x exceeds %s Slot %d budget 0x%x", hdr.WorkBufReq, slot.Engine, slot.Slot, slot.WorkBufReq)
			}
			if IsNP2KCoproc(hdr.CoprocKind) && hdr.WorkBufReq > XM6NeuProWorkBufReq {
				addErr("work_buf_req 0x%x exceeds NP2K workbuf budget 0x%x", hdr.WorkBufReq, XM6NeuProWorkBufReq)
			}
		}
	}

	// Gate 5 & 6: Payload bounds, slot capacity, and payload IEEE CRC-32.
	if hdr.PayloadOffset != ZMDHeaderSize {
		addErr("payload_offset %d != %d", hdr.PayloadOffset, ZMDHeaderSize)
	}
	if hdr.PayloadSize == 0 {
		addErr("payload_size cannot be zero")
	}
	payloadEnd := uint64(hdr.PayloadOffset) + uint64(hdr.PayloadSize)
	if payloadEnd > uint64(len(raw)) {
		addErr("truncated payload: need %d B, file has %d B", payloadEnd, len(raw))
	} else if payloadEnd < uint64(len(raw)) {
		addErr("trailing bytes after payload: file=%d B, expected=%d B", len(raw), payloadEnd)
	}

	capCeiling := hdr.MaxSlotCap
	if slotOK && (capCeiling == 0 || slot.MaxSlotCap < capCeiling) {
		capCeiling = slot.MaxSlotCap
	}
	if capCeiling > 0 && uint64(hdr.DstSubOffset)+uint64(hdr.PayloadSize) > uint64(capCeiling) {
		addErr("capacity overflow: dst_sub_offset(0x%x) + payload_size(0x%x) = 0x%x exceeds slot cap 0x%x",
			hdr.DstSubOffset, hdr.PayloadSize, uint64(hdr.DstSubOffset)+uint64(hdr.PayloadSize), capCeiling)
	}

	if hdr.PayloadOffset == ZMDHeaderSize && hdr.PayloadSize > 0 && payloadEnd <= uint64(len(raw)) {
		payload := raw[hdr.PayloadOffset:payloadEnd]
		info.ComputedPayloadCRC32 = crc32.ChecksumIEEE(payload)
		info.ComputedPayloadCRCHex = fmt.Sprintf("0x%08x", info.ComputedPayloadCRC32)
		info.PayloadCRCMatch = info.ComputedPayloadCRC32 == hdr.PayloadCRC32
		if !info.PayloadCRCMatch {
			addErr("payload_crc32 mismatch: header=%s computed=%s", hdr.PayloadCRC32Hex, info.ComputedPayloadCRCHex)
		}

		// Gate 7: Coprocessor-specific payload structural validation.
		if slotOK && !slot.Blocked {
			switch hdr.CoprocKind {
			case ZMDCoprocIPUPCNNPCmd:
				if hdr.DstSubOffset != slot.CmdOff {
					addErr("IPU_PCNNP_CMD dst_sub_offset 0x%x != stock cmd_off 0x%x", hdr.DstSubOffset, slot.CmdOff)
				}
				if len(payload) < 4 || (len(payload)&1) != 0 {
					addErr("IPU_PCNNP_CMD payload length %d must be even and >= 4", len(payload))
				} else {
					firstOp := le.Uint16(payload[0:2])
					lastOp := le.Uint16(payload[len(payload)-2:])
					if firstOp != PCNNPCmdStartOp || lastOp != PCNNPCmdHaltOp {
						addErr("IPU_PCNNP_CMD stream markers invalid: first=0x%04x (want 0x4080), last=0x%04x (want 0x0000)", firstOp, lastOp)
					}
				}
				if (hdr.Flags&ZMDFlagStrictTensors) != 0 && slot.StockCmdSize > 0 && hdr.PayloadSize != slot.StockCmdSize {
					addErr("IPU_PCNNP_CMD strict size mismatch: payload_size 0x%x != Slot %d (%s) stock cmd_sz 0x%x",
						hdr.PayloadSize, slot.Slot, slot.Alias, slot.StockCmdSize)
				}
			case ZMDCoprocIPUPCNNPFull:
				if hdr.DstSubOffset != 0 {
					addErr("IPU_PCNNP_FULL dst_sub_offset 0x%x must be 0", hdr.DstSubOffset)
				}
				pi, perr := ParsePCNNPFull(payload)
				if perr != nil {
					addErr("IPU_PCNNP_FULL payload invalid: %v", perr)
				} else {
					info.PCNNP = pi
					if pi.WorkBufSize > slot.WorkBufReq {
						addErr("IPU_PCNNP_FULL work_buf_size 0x%x exceeds slot budget 0x%x", pi.WorkBufSize, slot.WorkBufReq)
					}
					if (hdr.Flags&ZMDFlagStrictTensors) != 0 {
						if err := validatePCNNPTensorsAgainstSlot(pi, slot); err != nil {
							addErr("%v", err)
						}
					}
				}
			case ZMDCoprocNP2KCDNNFull, ZMDCoprocNP2KCDNNWtPatch:
				if hdr.DstSubOffset != 0 {
					addErr("NP2K dst_sub_offset 0x%x must be 0", hdr.DstSubOffset)
				}
				ni, nerr := ParseXM6NeuPro(payload)
				info.NeuPro = ni
				if nerr != nil {
					addErr("NP2K XM6NeuPro payload invalid: %v", nerr)
				}
			}
		}
	}

	info.Valid = len(info.Errors) == 0
	return info, nil
}

func validatePCNNPTensorsAgainstSlot(pi *PCNNPFullInfo, slot AFModelSlotSpec) error {
	if len(pi.Inputs) != 1 {
		return fmt.Errorf("strict tensor check: got %d inputs, want 1", len(pi.Inputs))
	}
	in := pi.Inputs[0]
	wantIn := slot.InputTensor
	if in.Width != wantIn.Width || in.Height != wantIn.Height || in.Channels != wantIn.Channels || in.DType != wantIn.DType {
		return fmt.Errorf("strict input tensor mismatch: got %dx%dx%d(%s), want %dx%dx%d(%s)",
			in.Width, in.Height, in.Channels, ZMDDtypeName(in.DType),
			wantIn.Width, wantIn.Height, wantIn.Channels, ZMDDtypeName(wantIn.DType))
	}
	if len(pi.Outputs) != len(slot.OutputTensors) {
		return fmt.Errorf("strict output tensor count mismatch: got %d, want %d", len(pi.Outputs), len(slot.OutputTensors))
	}
	for i, wantOut := range slot.OutputTensors {
		got := pi.Outputs[i]
		if got.Width != wantOut.Width || got.Height != wantOut.Height || got.Channels != wantOut.Channels ||
			got.DType != wantOut.DType || got.BufOff != wantOut.BufOff {
			return fmt.Errorf("strict output[%d] mismatch: got %dx%dx%d(%s)@0x%x, want %dx%dx%d(%s)@0x%x",
				i, got.Width, got.Height, got.Channels, ZMDDtypeName(got.DType), got.BufOff,
				wantOut.Width, wantOut.Height, wantOut.Channels, ZMDDtypeName(wantOut.DType), wantOut.BufOff)
		}
	}
	return nil
}

// ---------------- JSON Authoring Manifest & Host Packer ----------------

// ZMDManifest models the host-side JSON authoring manifest (schema "nknopen.zmd.v1").
type ZMDManifest struct {
	Schema    string             `json:"schema"`
	Target    ZMDManifestTarget  `json:"target"`
	Model     ZMDManifestModel   `json:"model"`
	Tensors   *ZMDManifestTensor `json:"tensors,omitempty"`
	NP2KEffTh []uint16           `json:"np2k_eff_th,omitempty"`
	Policy    *ZMDManifestPolicy `json:"policy,omitempty"`
}

type ZMDManifestTarget struct {
	Camera      string `json:"camera"`
	Firmware    string `json:"firmware"`
	Coprocessor string `json:"coprocessor,omitempty"`
	Slot        *int   `json:"slot,omitempty"`
	RPCID       string `json:"rpc_id,omitempty"`
	Subject     string `json:"subject,omitempty"`
}

type ZMDManifestModel struct {
	DisplayName  string `json:"display_name"`
	ShortTag     string `json:"short_tag"`
	Author       string `json:"author,omitempty"`
	Version      string `json:"version,omitempty"`
	License      string `json:"license,omitempty"`
	SourceFormat string `json:"source_format,omitempty"`
	SourceFile   string `json:"source_file"`
}

type ZMDManifestTensorItem struct {
	W      uint16  `json:"w"`
	H      uint16  `json:"h"`
	C      uint16  `json:"c"`
	DType  string  `json:"dtype"`
	Color  string  `json:"color,omitempty"`
	Scale  float64 `json:"scale,omitempty"`
	ZP     int32   `json:"zp,omitempty"`
	BufOff string  `json:"buf_off,omitempty"`
}

type ZMDManifestTensor struct {
	Input      *ZMDManifestTensorItem  `json:"input,omitempty"`
	Outputs    []ZMDManifestTensorItem `json:"outputs,omitempty"`
	NumClasses *uint16                 `json:"num_classes,omitempty"`
	NumAnchors *uint16                 `json:"num_anchors,omitempty"`
}

type ZMDManifestPolicy struct {
	AllowBootload *bool  `json:"allow_bootload,omitempty"`
	AllowHotswap  *bool  `json:"allow_hotswap,omitempty"`
	SmokeVerify   *bool  `json:"smoke_verify,omitempty"`
	StrictTensors *bool  `json:"strict_tensors,omitempty"`
	MaxInferUs    uint32 `json:"max_infer_us,omitempty"`
	Rollback      string `json:"rollback,omitempty"`
}

// ZMDPackOptions configures PackZMD for CLI or programmatic packing.
type ZMDPackOptions struct {
	SlotToken      string
	CoprocOverride string
	DisplayName    string
	ShortTag       string
	Author         string
	ModelVer       string
	License        string
	AllowBootload  *bool
	AllowHotswap   *bool
	SmokeVerify    *bool
	StrictTensors  *bool
	MaxInferUs     uint32
	RollbackPolicy uint8
	NP2KEffTh      []uint16
	InputOverride  *ZMDTensor
	OutputOverride []ZMDTensor
	NumClassesOvr  *uint16
	NumAnchorsOvr  *uint16
	InputScaleOvr  *float32
	InputZPOvr     *int32
}

func boolOrDefault(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

// PackZMD auto-detects a community Z8M1 wrapper, raw XM6NeuPro QDATA, full
// PCNNP v2.1 container, or raw CvAcc cmd stream, enforces all Z 8 v3.12 safety
// gates (including hard Slot-5 lockout and capacity ceilings), and emits a
// validated ".ZMD" v1 binary image.
func PackZMD(input []byte, opts ZMDPackOptions) ([]byte, *ZMDInfo, error) {
	if len(input) == 0 {
		return nil, nil, fmt.Errorf("input model payload is empty")
	}
	if IsZMD(input) {
		return nil, nil, fmt.Errorf("input is already a ZMD1 container (use 'nknopen z8 model inspect' instead)")
	}

	var explicitSlot *AFModelSlotSpec
	if strings.TrimSpace(opts.SlotToken) != "" {
		s, err := LookupAFModelSlotByName(opts.SlotToken)
		if err != nil {
			return nil, nil, err
		}
		if s.Blocked {
			return nil, nil, fmt.Errorf("%s", slot5LockoutErrorMsg)
		}
		explicitSlot = &s
	}

	var coprocOverride uint16
	if strings.TrimSpace(opts.CoprocOverride) != "" {
		c, err := ParseZMDCoproc(opts.CoprocOverride)
		if err != nil {
			return nil, nil, err
		}
		coprocOverride = c
	}

	var (
		slot        AFModelSlotSpec
		slotFound   bool
		coprocKind  uint16
		payload     []byte
		dstSubOff   uint32
		srcZ8M1CRC  uint32
		pcnnpInfo   *PCNNPFullInfo
		defaultName string
		defaultTag  string
		defaultVer  string
	)

	switch {
	case IsZ8M1(input):
		zh, stripped, err := ParseZ8M1(input)
		if err != nil {
			return nil, nil, err
		}
		s, ok := LookupIPUSlot(zh.TargetSlot)
		if !ok {
			return nil, nil, fmt.Errorf("Z8M1 mapped to unknown IPU slot %d", zh.TargetSlot)
		}
		if explicitSlot != nil && (explicitSlot.Engine != "IPU" || explicitSlot.Slot != s.Slot) {
			return nil, nil, fmt.Errorf("Z8M1 targets IPU Slot %d (%s), conflicting with --slot %s (%s Slot %d)",
				s.Slot, s.Alias, opts.SlotToken, explicitSlot.Engine, explicitSlot.Slot)
		}
		if coprocOverride != 0 && coprocOverride != ZMDCoprocIPUPCNNPCmd {
			return nil, nil, fmt.Errorf("Z8M1 wrapper carries a raw PCNNP cmd stream and requires coproc IPU_PCNNP_CMD, not %s", ZMDCoprocName(coprocOverride))
		}
		slot = s
		slotFound = true
		coprocKind = ZMDCoprocIPUPCNNPCmd
		payload = stripped
		dstSubOff = s.CmdOff
		srcZ8M1CRC = crc32.ChecksumIEEE(input)
		defaultName = fmt.Sprintf("IPU %s Custom", s.Alias)
		defaultTag = fmt.Sprintf("I:%s", s.Alias)
		if zh.TargetID == 0 && zh.JobIDOrRev > 0 && zh.JobIDOrRev < 100 {
			defaultVer = fmt.Sprintf("rev%d", zh.JobIDOrRev)
		}

	case IsXM6NeuPro(input):
		ni, err := ParseXM6NeuPro(input)
		if err != nil {
			return nil, nil, err
		}
		if explicitSlot != nil {
			if explicitSlot.Engine != "NP2K" {
				return nil, nil, fmt.Errorf("raw XM6NeuPro QDATA requires an NP2K slot (M1/M2/M0), not %s Slot %d", explicitSlot.Engine, explicitSlot.Slot)
			}
			slot = *explicitSlot
			slotFound = true
		} else if ni.InferredSlot != 0 {
			s, _ := LookupNP2KSlot(ni.InferredSlot)
			slot = s
			slotFound = true
		} else {
			return nil, nil, fmt.Errorf("cannot infer NP2K slot from XM6NeuPro size %d B; specify --slot m1|m2|m0", len(input))
		}
		coprocKind = ZMDCoprocNP2KCDNNFull
		if coprocOverride != 0 {
			if !IsNP2KCoproc(coprocOverride) {
				return nil, nil, fmt.Errorf("XM6NeuPro QDATA incompatible with coproc %s", ZMDCoprocName(coprocOverride))
			}
			coprocKind = coprocOverride
		}
		payload = input
		dstSubOff = 0
		defaultName = fmt.Sprintf("NP2K %s Custom", slot.Alias)
		defaultTag = fmt.Sprintf("N:%s", slot.Alias)
		defaultVer = fmt.Sprintf("%d.%d", ni.GeneratorMajor, ni.GeneratorMinor)

	case IsPCNNPFull(input):
		pi, err := ParsePCNNPFull(input)
		if err != nil {
			return nil, nil, err
		}
		pcnnpInfo = pi
		if explicitSlot != nil {
			if explicitSlot.Engine != "IPU" {
				return nil, nil, fmt.Errorf("PCNNP v2.1 container requires an IPU slot, not %s Slot %d", explicitSlot.Engine, explicitSlot.Slot)
			}
			slot = *explicitSlot
			slotFound = true
		} else {
			for _, cand := range z8AFModelSlots {
				if cand.Engine == "IPU" && cand.StockBlobSize == uint32(len(input)) {
					if cand.Blocked {
						return nil, nil, fmt.Errorf("%s", slot5LockoutErrorMsg)
					}
					slot = cloneSlotSpec(cand)
					slotFound = true
					break
				}
			}
			if !slotFound {
				return nil, nil, fmt.Errorf("cannot infer IPU slot from PCNNP v2.1 size %d B; specify --slot (e.g. 744, 700, 770)", len(input))
			}
		}
		coprocKind = ZMDCoprocIPUPCNNPFull
		if coprocOverride != 0 {
			if coprocOverride != ZMDCoprocIPUPCNNPFull {
				return nil, nil, fmt.Errorf("full PCNNP v2.1 container requires IPU_PCNNP_FULL, not %s", ZMDCoprocName(coprocOverride))
			}
		}
		payload = input
		dstSubOff = 0
		defaultName = fmt.Sprintf("IPU %s Full", slot.Alias)
		defaultTag = fmt.Sprintf("I:%s", slot.Alias)
		defaultVer = fmt.Sprintf("pcnnp-%d.%d", pi.VersionMajor, pi.VersionMinor)

	default:
		// Raw CvAcc 16-bit LE command stream (starts 0x4080, ends 0x0000).
		if len(input) >= 4 && (len(input)&1) == 0 &&
			binary.LittleEndian.Uint16(input[0:2]) == PCNNPCmdStartOp &&
			binary.LittleEndian.Uint16(input[len(input)-2:]) == PCNNPCmdHaltOp {
			if explicitSlot != nil {
				if explicitSlot.Engine != "IPU" {
					return nil, nil, fmt.Errorf("raw PCNNP cmd stream requires an IPU slot, not %s Slot %d", explicitSlot.Engine, explicitSlot.Slot)
				}
				slot = *explicitSlot
				slotFound = true
			} else {
				for _, cand := range z8AFModelSlots {
					if cand.Engine == "IPU" && cand.StockCmdSize == uint32(len(input)) {
						if cand.Blocked {
							return nil, nil, fmt.Errorf("%s", slot5LockoutErrorMsg)
						}
						slot = cloneSlotSpec(cand)
						slotFound = true
						break
					}
				}
				if !slotFound {
					return nil, nil, fmt.Errorf("cannot infer IPU slot from raw CvAcc cmd stream size %d B; specify --slot", len(input))
				}
			}
			coprocKind = ZMDCoprocIPUPCNNPCmd
			if coprocOverride != 0 && coprocOverride != ZMDCoprocIPUPCNNPCmd {
				return nil, nil, fmt.Errorf("raw CvAcc cmd stream requires IPU_PCNNP_CMD, not %s", ZMDCoprocName(coprocOverride))
			}
			payload = input
			dstSubOff = slot.CmdOff
			defaultName = fmt.Sprintf("IPU %s Cmd", slot.Alias)
			defaultTag = fmt.Sprintf("I:%s", slot.Alias)
		} else {
			return nil, nil, fmt.Errorf("unrecognized model binary format (%d B; expected Z8M1 wrapper, XM6NeuPro QDATA, PCNNP v2.1 container, or raw CvAcc 0x4080..0x0000 stream)", len(input))
		}
	}

	if !slotFound {
		return nil, nil, fmt.Errorf("failed to resolve target Z 8 v3.12 slot")
	}
	if slot.Blocked {
		return nil, nil, fmt.Errorf("%s", slot5LockoutErrorMsg)
	}
	if err := CheckSlot5Lockout(coprocKind, slot.Slot, slot.RPCOrMsgID); err != nil {
		return nil, nil, err
	}

	// Hard capacity check BEFORE anything else.
	if uint64(dstSubOff)+uint64(len(payload)) > uint64(slot.MaxSlotCap) {
		return nil, nil, fmt.Errorf("capacity overflow for %s Slot %d (%s): dst_sub_offset(0x%x) + payload(0x%x) = 0x%x exceeds max_slot_cap 0x%x",
			slot.Engine, slot.Slot, slot.Alias, dstSubOff, len(payload), uint64(dstSubOff)+uint64(len(payload)), slot.MaxSlotCap)
	}

	strictDefault := true
	if slot.Engine == "IPU" && slot.Slot == 8 && coprocKind == ZMDCoprocIPUPCNNPFull {
		strictDefault = false // Sandbox Slot 8 allows arbitrary valid PCNNP v2.1 topologies
	}
	strict := boolOrDefault(opts.StrictTensors, strictDefault)
	allowBoot := boolOrDefault(opts.AllowBootload, true)
	allowHot := boolOrDefault(opts.AllowHotswap, true)
	smokeVerify := boolOrDefault(opts.SmokeVerify, true)

	var flags uint32
	if allowHot {
		flags |= ZMDFlagAllowHotswap
	}
	if allowBoot {
		flags |= ZMDFlagAllowBootload
	}
	if smokeVerify {
		flags |= ZMDFlagSmokeVerify
	}
	if strict {
		flags |= ZMDFlagStrictTensors
	}
	if slot.Expert {
		flags |= ZMDFlagExpertSlot
	}
	if coprocKind == ZMDCoprocNP2KCDNNFull {
		flags |= ZMDFlagRequiresReinit
	}
	if strings.Contains(strings.ToUpper(opts.License), "NC") {
		flags |= ZMDFlagNonCommercial
	}
	if len(opts.NP2KEffTh) > AFModelNP2KThCount {
		return nil, nil, fmt.Errorf("np2k_eff_th has %d entries (max %d)", len(opts.NP2KEffTh), AFModelNP2KThCount)
	}
	var np2kTh [AFModelNP2KThCount]uint16
	if len(opts.NP2KEffTh) > 0 {
		if slot.Engine != "NP2K" {
			return nil, nil, fmt.Errorf("np2k_eff_th overrides are only valid for NP2K slots, not %s Slot %d", slot.Engine, slot.Slot)
		}
		flags |= ZMDFlagHasNP2KTh
		copy(np2kTh[:], opts.NP2KEffTh)
	}

	// Build tensor & quantization metadata.
	inT := slot.InputTensor
	outs := append([]ZMDTensor(nil), slot.OutputTensors...)
	if pcnnpInfo != nil && !strict {
		if len(pcnnpInfo.Inputs) > 0 {
			inT = pcnnpInfo.Inputs[0]
		}
		if len(pcnnpInfo.Outputs) > 0 && len(pcnnpInfo.Outputs) <= AFModelMaxOutputs {
			outs = append([]ZMDTensor(nil), pcnnpInfo.Outputs...)
		}
	}
	if opts.InputOverride != nil {
		inT = *opts.InputOverride
	}
	if len(opts.OutputOverride) > 0 {
		if len(opts.OutputOverride) > AFModelMaxOutputs {
			return nil, nil, fmt.Errorf("manifest specifies %d outputs (max %d)", len(opts.OutputOverride), AFModelMaxOutputs)
		}
		outs = append([]ZMDTensor(nil), opts.OutputOverride...)
	}
	var outArr [AFModelMaxOutputs]ZMDTensor
	for i := 0; i < len(outs) && i < AFModelMaxOutputs; i++ {
		outArr[i] = outs[i]
	}

	numClasses := slot.NumClasses
	if opts.NumClassesOvr != nil {
		numClasses = *opts.NumClassesOvr
	}
	numAnchors := slot.NumAnchors
	if opts.NumAnchorsOvr != nil {
		numAnchors = *opts.NumAnchorsOvr
	}

	quantScheme := ZMDQuantIPUFP16
	scaleBits := IPUInputScaleF32Bits
	leakySlope := uint32(0)
	if slot.Engine == "NP2K" {
		quantScheme = ZMDQuantNP2KINT16QAT
		scaleBits = NP2KInputScaleF32Bits
		leakySlope = XM6NeuProLeakyQ412
	}
	if opts.InputScaleOvr != nil {
		scaleBits = math.Float32bits(*opts.InputScaleOvr)
	}
	var inputZP int32
	if opts.InputZPOvr != nil {
		inputZP = *opts.InputZPOvr
	}

	maxInferUs := opts.MaxInferUs
	if maxInferUs == 0 {
		maxInferUs = 25000
	}
	displayName := strings.TrimSpace(opts.DisplayName)
	if displayName == "" {
		displayName = defaultName
	}
	shortTag := strings.TrimSpace(opts.ShortTag)
	if shortTag == "" {
		shortTag = defaultTag
	}
	modelVer := strings.TrimSpace(opts.ModelVer)
	if modelVer == "" {
		modelVer = defaultVer
	}

	workBufReq := slot.WorkBufReq
	if pcnnpInfo != nil && pcnnpInfo.WorkBufSize <= slot.WorkBufReq {
		workBufReq = pcnnpInfo.WorkBufSize
	}

	hdr := ZMDHeader{
		Magic:           ZMDMagic,
		FormatVer:       ZMDVersion,
		HdrSize:         ZMDHeaderSize,
		TargetCamID:     ZMDCamZ8,
		TargetFWVer:     ZMDFwZ8312,
		CoprocKind:      coprocKind,
		TargetSlot:      slot.Slot,
		SubjectCat:      slot.SubjectCat,
		RPCOrMsgID:      slot.RPCOrMsgID,
		Flags:           flags,
		CompatHash32:    slot.CompatHash32(),
		PayloadOffset:   ZMDHeaderSize,
		PayloadSize:     uint32(len(payload)),
		DstSubOffset:    dstSubOff,
		MaxSlotCap:      slot.MaxSlotCap,
		WorkBufReq:      workBufReq,
		PayloadCRC32:    crc32.ChecksumIEEE(payload),
		SrcZ8M1CRC32:    srcZ8M1CRC,
		MaxInferUs:      maxInferUs,
		NumInputs:       1,
		NumOutputs:      uint8(len(outs)),
		InputColorSpace: ZMDColorRGBU8Div256,
		QuantScheme:     quantScheme,
		InputScaleF32:   scaleBits,
		InputZeroPoint:  inputZP,
		LeakySlopeQ412:  leakySlope,
		NumClasses:      numClasses,
		NumAnchors:      numAnchors,
		InTensor:        inT,
		OutTensors:      outArr,
		DisplayName:     displayName,
		ShortTag:        shortTag,
		Author:          strings.TrimSpace(opts.Author),
		ModelVer:        modelVer,
		NP2KEffTh:       np2kTh,
		RollbackPolicy:  opts.RollbackPolicy,
	}

	hdrBytes := EncodeZMDHeader(hdr)
	out := make([]byte, ZMDHeaderSize+len(payload))
	copy(out[:ZMDHeaderSize], hdrBytes)
	copy(out[ZMDHeaderSize:], payload)

	info, err := ParseZMD(out)
	if err != nil {
		return nil, nil, err
	}
	if !info.Valid {
		return nil, info, fmt.Errorf("packed ZMD failed validation: %s", strings.Join(info.Errors, "; "))
	}
	return out, info, nil
}

// ParseZMDManifest decodes and validates a host-side nknopen.zmd.v1 JSON manifest.
func ParseZMDManifest(raw []byte) (*ZMDManifest, error) {
	var m ZMDManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("parse ZMD manifest JSON: %w", err)
	}
	if m.Schema != AFModelSchemaV1 {
		return nil, fmt.Errorf("unsupported ZMD manifest schema %q (want %q)", m.Schema, AFModelSchemaV1)
	}
	if cam := strings.ToUpper(strings.TrimSpace(m.Target.Camera)); cam != "" && cam != "Z8" && cam != "Z 8" && cam != "EX2070" && cam != "0X2070" {
		return nil, fmt.Errorf("unsupported manifest target.camera %q (want \"Z8\")", m.Target.Camera)
	}
	if fw := strings.TrimSpace(m.Target.Firmware); fw != "" && fw != "3.12.00" && fw != "3.12" && strings.ToLower(fw) != "0x00031200" {
		return nil, fmt.Errorf("unsupported manifest target.firmware %q (want \"3.12.00\")", m.Target.Firmware)
	}
	if strings.TrimSpace(m.Model.SourceFile) == "" {
		return nil, fmt.Errorf("manifest missing model.source_file")
	}
	return &m, nil
}

// PackZMDFromManifest loads a nknopen.zmd.v1 JSON manifest, reads its referenced
// source binary (relative to manifestPath's directory), and packs a verified .ZMD v1.
func PackZMDFromManifest(manifestPath string) ([]byte, *ZMDInfo, error) {
	rawMan, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read manifest %s: %w", manifestPath, err)
	}
	m, err := ParseZMDManifest(rawMan)
	if err != nil {
		return nil, nil, err
	}

	// Resolve target slot token from manifest fields (enforcing Slot-5 lockout early).
	slotTok := ""
	if strings.TrimSpace(m.Target.RPCID) != "" {
		slotTok = strings.TrimSpace(m.Target.RPCID)
	} else if m.Target.Slot != nil {
		cop := strings.ToUpper(strings.TrimSpace(m.Target.Coprocessor))
		if strings.HasPrefix(cop, "NP2K") {
			slotTok = fmt.Sprintf("np2k:%d", *m.Target.Slot)
		} else {
			slotTok = fmt.Sprintf("ipu:%d", *m.Target.Slot)
		}
	} else if strings.TrimSpace(m.Target.Subject) != "" {
		slotTok = strings.TrimSpace(m.Target.Subject)
	}

	// Cross-check slot vs rpc_id if both are supplied in manifest.
	if m.Target.Slot != nil && strings.TrimSpace(m.Target.RPCID) != "" {
		byRPC, err := LookupAFModelSlotByName(m.Target.RPCID)
		if err != nil {
			return nil, nil, err
		}
		if byRPC.Blocked {
			return nil, nil, fmt.Errorf("%s", slot5LockoutErrorMsg)
		}
		if int(byRPC.Slot) != *m.Target.Slot {
			return nil, nil, fmt.Errorf("manifest target.slot (%d) conflicts with target.rpc_id (%s -> slot %d)",
				*m.Target.Slot, m.Target.RPCID, byRPC.Slot)
		}
	}
	if slotTok != "" {
		s, err := LookupAFModelSlotByName(slotTok)
		if err != nil {
			return nil, nil, err
		}
		if s.Blocked {
			return nil, nil, fmt.Errorf("%s", slot5LockoutErrorMsg)
		}
	}

	srcPath := m.Model.SourceFile
	if !filepath.IsAbs(srcPath) {
		srcPath = filepath.Join(filepath.Dir(manifestPath), srcPath)
	}
	srcRaw, err := os.ReadFile(srcPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read manifest source_file %s: %w", srcPath, err)
	}

	opts := ZMDPackOptions{
		SlotToken:      slotTok,
		CoprocOverride: m.Target.Coprocessor,
		DisplayName:    m.Model.DisplayName,
		ShortTag:       m.Model.ShortTag,
		Author:         m.Model.Author,
		ModelVer:       m.Model.Version,
		License:        m.Model.License,
		NP2KEffTh:      m.NP2KEffTh,
	}
	if m.Policy != nil {
		opts.AllowBootload = m.Policy.AllowBootload
		opts.AllowHotswap = m.Policy.AllowHotswap
		opts.SmokeVerify = m.Policy.SmokeVerify
		opts.StrictTensors = m.Policy.StrictTensors
		opts.MaxInferUs = m.Policy.MaxInferUs
		switch strings.ToUpper(strings.TrimSpace(m.Policy.Rollback)) {
		case "", "AUTO_STOCK_ON_FAIL", "AUTO_STOCK":
			opts.RollbackPolicy = ZMDRollbackAutoStock
		case "FALLBACK_AND_QUARANTINE", "QUARANTINE":
			opts.RollbackPolicy = ZMDRollbackQuarantine
		default:
			return nil, nil, fmt.Errorf("unknown manifest policy.rollback %q", m.Policy.Rollback)
		}
	}
	if m.Tensors != nil {
		if m.Tensors.Input != nil {
			dt, err := ParseZMDDtype(m.Tensors.Input.DType)
			if err != nil {
				return nil, nil, fmt.Errorf("manifest tensors.input.dtype: %w", err)
			}
			t := ZMDTensor{
				Width: m.Tensors.Input.W, Height: m.Tensors.Input.H,
				Channels: m.Tensors.Input.C, DType: dt, DTypeStr: ZMDDtypeName(dt),
			}
			opts.InputOverride = &t
			if m.Tensors.Input.Scale != 0 {
				sf := float32(m.Tensors.Input.Scale)
				opts.InputScaleOvr = &sf
			}
			zp := m.Tensors.Input.ZP
			opts.InputZPOvr = &zp
		}
		if len(m.Tensors.Outputs) > 0 {
			for i, o := range m.Tensors.Outputs {
				dt, err := ParseZMDDtype(o.DType)
				if err != nil {
					return nil, nil, fmt.Errorf("manifest tensors.outputs[%d].dtype: %w", i, err)
				}
				var boff uint64
				if strings.TrimSpace(o.BufOff) != "" {
					boff, err = strconv.ParseUint(strings.TrimSpace(o.BufOff), 0, 32)
					if err != nil {
						return nil, nil, fmt.Errorf("manifest tensors.outputs[%d].buf_off %q: %w", i, o.BufOff, err)
					}
				}
				opts.OutputOverride = append(opts.OutputOverride, ZMDTensor{
					Width: o.W, Height: o.H, Channels: o.C,
					DType: dt, DTypeStr: ZMDDtypeName(dt), BufOff: uint32(boff),
				})
			}
		}
		opts.NumClassesOvr = m.Tensors.NumClasses
		opts.NumAnchorsOvr = m.Tensors.NumAnchors
	}

	return PackZMD(srcRaw, opts)
}

// IsPCNNPCmd reports whether raw looks like a raw 16-bit LE CvAcc command stream
// starting with 0x4080 (start) and ending with 0x0000 (halt).
func IsPCNNPCmd(raw []byte) bool {
	if len(raw) < 4 || (len(raw)&1) != 0 {
		return false
	}
	le := binary.LittleEndian
	return le.Uint16(raw[0:2]) == PCNNPCmdStartOp && le.Uint16(raw[len(raw)-2:]) == PCNNPCmdHaltOp
}

func afmIsDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func afmIsAlnum(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func afmStemUpper(fname string) string {
	base := filepath.Base(strings.TrimSpace(fname))
	if ext := filepath.Ext(base); ext != "" && len(ext) < len(base) {
		base = base[:len(base)-len(ext)]
	}
	return strings.ToUpper(base)
}

// afmHasTok mirrors mod_af_model.c:afm_has_tok():
// boundMode 0 = any substring, 1 = not digit-adjacent, 2 = non-alnum-bounded.
func afmHasTok(upperStem, tok string, boundMode int) bool {
	slen := len(upperStem)
	tlen := len(tok)
	if tlen == 0 || tlen > slen {
		return false
	}
	for i := 0; i+tlen <= slen; i++ {
		if upperStem[i:i+tlen] != tok {
			continue
		}
		switch boundMode {
		case 1:
			prevDig := i > 0 && afmIsDigit(upperStem[i-1])
			nextDig := i+tlen < slen && afmIsDigit(upperStem[i+tlen])
			if prevDig || nextDig {
				continue
			}
		case 2:
			prevAN := i > 0 && afmIsAlnum(upperStem[i-1])
			nextAN := i+tlen < slen && afmIsAlnum(upperStem[i+tlen])
			if prevAN || nextAN {
				continue
			}
		}
		return true
	}
	return false
}

// InferIPUSlotFromFilenameOrSize mirrors mod_af_model.c:afm_infer_ipu_slot_raw().
// Always enforces unconditional HARD Slot-5 (760 / 0x02F8 Scene AE/AWB/ADL) lockout
// before resolving any slot token or stock size.
func InferIPUSlotFromFilenameOrSize(filename string, size uint32, isFull bool) (AFModelSlotSpec, string, error) {
	if strings.TrimSpace(filename) != "" {
		up := afmStemUpper(filename)

		// 1. Unconditional HARD Slot-5 (760 / 0x02F8 Scene AE/AWB/ADL) lockout FIRST!
		if afmHasTok(up, "760", 1) ||
			afmHasTok(up, "02F8", 2) ||
			afmHasTok(up, "2F8", 2) ||
			afmHasTok(up, "SCN", 0) ||
			afmHasTok(up, "SCENE", 0) ||
			afmHasTok(up, "S5", 2) ||
			afmHasTok(up, "SLOT5", 2) ||
			afmHasTok(up, "SLOT_5", 2) ||
			afmHasTok(up, "SLOT-5", 2) {
			s5, _ := LookupIPUSlot(AFModelIPUBlockedSlot)
			return s5, "filename", fmt.Errorf("%s", slot5LockoutErrorMsg)
		}

		// 2. Exact numeric slot / msg_id / explicit SLOT<n> tokens.
		type slotHint struct {
			slot   uint8
			toks1  []string
			toks2  []string
		}
		exactHints := []slotHint{
			{6, []string{"744"}, []string{"02E8", "SLOT6", "SLOT_6", "SLOT-6"}},
			{7, []string{"754"}, []string{"02F2", "SLOT7", "SLOT_7", "SLOT-7"}},
			{0, []string{"700"}, []string{"02BC", "SLOT0", "SLOT_0", "SLOT-0"}},
			{3, []string{"740"}, []string{"02E4", "SLOT3", "SLOT_3", "SLOT-3"}},
			{4, []string{"750"}, []string{"02EE", "SLOT4", "SLOT_4", "SLOT-4"}},
			{1, []string{"710"}, []string{"02C6", "SLOT1", "SLOT_1", "SLOT-1"}},
			{2, []string{"720"}, []string{"02D0", "SLOT2", "SLOT_2", "SLOT-2"}},
			{8, []string{"770"}, []string{"0302", "SLOT8", "SLOT_8", "SLOT-8"}},
		}
		for _, h := range exactHints {
			for _, t := range h.toks1 {
				if afmHasTok(up, t, 1) {
					s, _ := LookupIPUSlot(h.slot)
					return s, "filename", nil
				}
			}
			for _, t := range h.toks2 {
				if afmHasTok(up, t, 2) {
					s, _ := LookupIPUSlot(h.slot)
					return s, "filename", nil
				}
			}
		}

		// 3. Primary subject name tokens (before EYE so "BIRD_EYE" maps to Bird S6).
		if afmHasTok(up, "BIRD", 0) || afmHasTok(up, "BRD", 0) {
			s, _ := LookupIPUSlot(6)
			return s, "filename", nil
		}
		if afmHasTok(up, "AIR", 0) || afmHasTok(up, "PLANE", 0) {
			s, _ := LookupIPUSlot(7)
			return s, "filename", nil
		}
		if afmHasTok(up, "PEO", 0) || afmHasTok(up, "FACE", 0) {
			s, _ := LookupIPUSlot(0)
			return s, "filename", nil
		}
		if afmHasTok(up, "ANI", 0) {
			s, _ := LookupIPUSlot(3)
			return s, "filename", nil
		}
		if afmHasTok(up, "VEH", 0) {
			s, _ := LookupIPUSlot(4)
			return s, "filename", nil
		}

		// 4. Expert slot tokens.
		if afmHasTok(up, "EYE", 0) {
			s, _ := LookupIPUSlot(1)
			return s, "filename", nil
		}
		if afmHasTok(up, "ROL", 0) {
			s, _ := LookupIPUSlot(2)
			return s, "filename", nil
		}
		if afmHasTok(up, "SBX", 0) || afmHasTok(up, "SANDBOX", 0) || afmHasTok(up, "S8", 2) {
			s, _ := LookupIPUSlot(8)
			return s, "filename", nil
		}
	}

	// 5. Exact stock blob/cmd size fallback (including Slot-5 lockout).
	for _, cand := range z8AFModelSlots {
		if cand.Engine != "IPU" {
			continue
		}
		matchSz := cand.StockCmdSize
		if isFull {
			matchSz = cand.StockBlobSize
		}
		if matchSz != 0 && size == matchSz {
			if cand.Blocked {
				return cloneSlotSpec(cand), "stock_size", fmt.Errorf("%s", slot5LockoutErrorMsg)
			}
			return cloneSlotSpec(cand), "stock_size", nil
		}
	}
	return AFModelSlotSpec{}, "none", nil
}

// InferNP2KSlotFromFilenameOrSize mirrors mod_af_model.c:afm_infer_np2k_slot_raw().
func InferNP2KSlotFromFilenameOrSize(filename string, size uint32) (AFModelSlotSpec, string, bool) {
	if size == 0x0FE9B0 {
		s, _ := LookupNP2KSlot(1)
		return s, "stock_size", true
	}
	if size == 0x108770 {
		s, _ := LookupNP2KSlot(2)
		return s, "stock_size", true
	}
	if strings.TrimSpace(filename) != "" {
		up := afmStemUpper(filename)
		if afmHasTok(up, "VEH", 0) || afmHasTok(up, "M1", 2) || afmHasTok(up, "0020", 1) {
			s, _ := LookupNP2KSlot(1)
			return s, "filename", true
		}
		if afmHasTok(up, "ANI", 0) || afmHasTok(up, "M2", 2) || afmHasTok(up, "001F", 2) {
			s, _ := LookupNP2KSlot(2)
			return s, "filename", true
		}
		if afmHasTok(up, "M0", 2) || afmHasTok(up, "0017", 1) {
			s, _ := LookupNP2KSlot(0)
			return s, "filename", true
		}
	}
	return AFModelSlotSpec{}, "none", false
}

// ModelInspectReport summarizes auto-detected format, inferred slot, integrity,
// and safety verdict for a .ZMD v1 package or unpacked raw .BIN model.
type ModelInspectReport struct {
	Path              string         `json:"path,omitempty"`
	Filename          string         `json:"filename,omitempty"`
	FileSize          int64          `json:"file_size"`
	Format            string         `json:"format"`
	FormatClass       string         `json:"format_class,omitempty"`
	Valid             bool           `json:"valid"`
	SafetyVerdict     string         `json:"safety_verdict,omitempty"`
	BlockedSlot5      bool           `json:"blocked_slot5,omitempty"`
	DetectedEngine    string         `json:"detected_engine,omitempty"`
	DetectedSlot      *uint8         `json:"detected_slot,omitempty"`
	DetectedSlotAlias string         `json:"detected_slot_alias,omitempty"`
	DetectedSlotName  string         `json:"detected_slot_name,omitempty"`
	DetectedRPCOrMsg  uint32         `json:"detected_rpc_or_msg_id,omitempty"`
	DetectedCoproc    string         `json:"detected_coproc,omitempty"`
	SlotInferredBy    string         `json:"slot_inferred_by,omitempty"`
	PayloadOffset     uint32         `json:"payload_offset,omitempty"`
	PayloadSize       uint32         `json:"payload_size,omitempty"`
	PayloadCRC32      uint32         `json:"payload_crc32,omitempty"`
	PayloadCRC32Hex   string         `json:"payload_crc32_hex,omitempty"`
	ZMD               *ZMDInfo       `json:"zmd,omitempty"`
	Z8M1              *Z8M1Header    `json:"z8m1,omitempty"`
	XM6NeuPro         *XM6NeuProInfo `json:"xm6neupro,omitempty"`
	PCNNP             *PCNNPFullInfo `json:"pcnnp,omitempty"`
	Errors            []string       `json:"errors,omitempty"`
}

func setReportSlot(rep *ModelInspectReport, slot AFModelSlotSpec, inferredBy, coproc string) {
	s := slot.Slot
	rep.DetectedEngine = slot.Engine
	rep.DetectedSlot = &s
	rep.DetectedSlotAlias = slot.Alias
	rep.DetectedSlotName = slot.Name
	rep.DetectedRPCOrMsg = slot.RPCOrMsgID
	rep.DetectedCoproc = coproc
	rep.SlotInferredBy = inferredBy
}

func finalizeAFModelVerdict(rep *ModelInspectReport, expertSlot bool) {
	if rep.BlockedSlot5 {
		rep.Valid = false
		rep.SafetyVerdict = AFModelSafetyBlockedSlot5
		return
	}
	if !rep.Valid || len(rep.Errors) > 0 {
		rep.Valid = false
		rep.SafetyVerdict = AFModelSafetyRejected
		return
	}
	if expertSlot {
		rep.SafetyVerdict = AFModelSafetySafeExpert
	} else {
		rep.SafetyVerdict = AFModelSafetySafe
	}
}

func inspectAFModelBytes(raw []byte, filename string, requireSlotBind bool) *ModelInspectReport {
	rep := &ModelInspectReport{
		Filename: filepath.Base(strings.TrimSpace(filename)),
		FileSize: int64(len(raw)),
	}
	if strings.TrimSpace(filename) == "" {
		rep.Filename = ""
	}
	if len(raw) < 4 || len(raw) > ZMDMaxFileBytes {
		rep.Format = "UNKNOWN"
		rep.FormatClass = "UNKNOWN"
		rep.Errors = append(rep.Errors, fmt.Sprintf("invalid model file size %d B (want 4..%d B)", len(raw), ZMDMaxFileBytes))
		finalizeAFModelVerdict(rep, false)
		return rep
	}

	extLower := strings.ToLower(filepath.Ext(rep.Filename))

	// Case 0: Standard 256-byte "ZMD1" v1 container (.ZMD or .BIN).
	if IsZMD(raw) {
		rep.Format = "ZMD1"
		rep.FormatClass = "ZMD1 v1 Container"
		info, err := ParseZMD(raw)
		if err != nil {
			rep.Errors = append(rep.Errors, err.Error())
			finalizeAFModelVerdict(rep, false)
			return rep
		}
		rep.ZMD = info
		rep.PayloadOffset = info.Header.PayloadOffset
		rep.PayloadSize = info.Header.PayloadSize
		rep.PayloadCRC32 = info.ComputedPayloadCRC32
		if info.ComputedPayloadCRCHex != "" {
			rep.PayloadCRC32Hex = info.ComputedPayloadCRCHex
		} else {
			rep.PayloadCRC32Hex = info.Header.PayloadCRC32Hex
		}
		rep.DetectedCoproc = info.Header.CoprocName
		rep.SlotInferredBy = "header"
		var expert bool
		if IsIPUCoproc(info.Header.CoprocKind) {
			if s, ok := LookupIPUSlot(info.Header.TargetSlot); ok {
				setReportSlot(rep, s, "header", info.Header.CoprocName)
				expert = s.Expert
				if s.Blocked {
					rep.BlockedSlot5 = true
				}
			}
		} else if IsNP2KCoproc(info.Header.CoprocKind) {
			if s, ok := LookupNP2KSlot(info.Header.TargetSlot); ok {
				setReportSlot(rep, s, "header", info.Header.CoprocName)
				expert = s.Expert
			}
		}
		if err := CheckSlot5Lockout(info.Header.CoprocKind, info.Header.TargetSlot, info.Header.RPCOrMsgID); err != nil {
			rep.BlockedSlot5 = true
		}
		if (info.Header.Flags & ZMDFlagExpertSlot) != 0 {
			expert = true
		}
		rep.Valid = info.Valid
		rep.Errors = append(rep.Errors, info.Errors...)
		finalizeAFModelVerdict(rep, expert)
		return rep
	}

	// Matching mod_af_model.c: non-ZMD1 payloads are rejected if carrying .ZMD extension.
	if extLower == ".zmd" {
		rep.Format = "UNKNOWN"
		rep.FormatClass = "UNKNOWN"
		rep.Errors = append(rep.Errors, fmt.Sprintf(".ZMD file %q missing \"ZMD1\" magic (non-ZMD1 unpacked models must use .BIN)", rep.Filename))
		finalizeAFModelVerdict(rep, false)
		return rep
	}

	// Format A: Community 64-byte "Z8M1" wrapper (e.g. PCNNP744_E75_PREVIEW.BIN).
	if IsZ8M1(raw) {
		rep.Format = "Z8M1"
		rep.FormatClass = "Format A (Z8M1)"
		hdr, payload, err := ParseZ8M1(raw)
		rep.Z8M1 = hdr
		if hdr != nil {
			rep.PayloadOffset = Z8M1HeaderSize
			rep.PayloadSize = hdr.PayloadSize
			rep.PayloadCRC32 = hdr.ComputedPayloadCRC32
			if hdr.ComputedPayloadCRC32 != 0 {
				rep.PayloadCRC32Hex = fmt.Sprintf("0x%08x", hdr.ComputedPayloadCRC32)
			} else {
				rep.PayloadCRC32Hex = hdr.PayloadCRC32Hex
			}
			if hdr.JobIDOrRev == AFModelIPUBlockedMsgID {
				s5, _ := LookupIPUSlot(AFModelIPUBlockedSlot)
				setReportSlot(rep, s5, "header", ZMDCoprocName(ZMDCoprocIPUPCNNPCmd))
				rep.BlockedSlot5 = true
			}
		}
		if err != nil {
			if strings.Contains(err.Error(), "HARD-BLOCKED") {
				rep.BlockedSlot5 = true
			}
			rep.Errors = append(rep.Errors, err.Error())
			finalizeAFModelVerdict(rep, false)
			return rep
		}
		slot, ok := LookupIPUSlot(hdr.TargetSlot)
		if !ok {
			rep.Errors = append(rep.Errors, fmt.Sprintf("Z8M1 resolved unknown IPU slot %d", hdr.TargetSlot))
			finalizeAFModelVerdict(rep, false)
			return rep
		}
		setReportSlot(rep, slot, "target_id", ZMDCoprocName(ZMDCoprocIPUPCNNPCmd))
		rep.PayloadSize = uint32(len(payload))
		rep.PayloadCRC32 = crc32.ChecksumIEEE(payload)
		rep.PayloadCRC32Hex = fmt.Sprintf("0x%08x", rep.PayloadCRC32)
		if slot.Blocked {
			rep.BlockedSlot5 = true
			rep.Errors = append(rep.Errors, slot5LockoutErrorMsg)
			finalizeAFModelVerdict(rep, false)
			return rep
		}
		if uint64(slot.CmdOff)+uint64(len(payload)) > uint64(slot.MaxSlotCap) {
			rep.Errors = append(rep.Errors, fmt.Sprintf("capacity overflow for IPU Slot %d (%s): cmd_off(0x%x) + payload(0x%x) = 0x%x exceeds max_slot_cap 0x%x",
				slot.Slot, slot.Alias, slot.CmdOff, len(payload), uint64(slot.CmdOff)+uint64(len(payload)), slot.MaxSlotCap))
			finalizeAFModelVerdict(rep, slot.Expert)
			return rep
		}
		rep.Valid = true
		finalizeAFModelVerdict(rep, slot.Expert)
		return rep
	}

	// Format B: Unpacked raw XM6NeuPro (CdnnQdata v2.2022) .BIN.
	if IsXM6NeuPro(raw) {
		rep.Format = "XM6NeuPro"
		rep.FormatClass = "Format B (XM6NeuPro)"
		rep.PayloadOffset = 0
		rep.PayloadSize = uint32(len(raw))
		rep.PayloadCRC32 = crc32.ChecksumIEEE(raw)
		rep.PayloadCRC32Hex = fmt.Sprintf("0x%08x", rep.PayloadCRC32)
		ni, err := ParseXM6NeuPro(raw)
		rep.XM6NeuPro = ni
		if err != nil {
			rep.Errors = append(rep.Errors, err.Error())
			finalizeAFModelVerdict(rep, false)
			return rep
		}
		slot, inferredBy, found := InferNP2KSlotFromFilenameOrSize(rep.Filename, uint32(len(raw)))
		if found {
			setReportSlot(rep, slot, inferredBy, ZMDCoprocName(ZMDCoprocNP2KCDNNFull))
			if uint32(len(raw)) > slot.MaxSlotCap {
				rep.Errors = append(rep.Errors, fmt.Sprintf("capacity overflow for NP2K Slot %d (%s): payload(0x%x) exceeds max_slot_cap 0x%x",
					slot.Slot, slot.Alias, len(raw), slot.MaxSlotCap))
				finalizeAFModelVerdict(rep, slot.Expert)
				return rep
			}
			rep.Valid = true
			finalizeAFModelVerdict(rep, slot.Expert)
			return rep
		}
		rep.DetectedEngine = "NP2K"
		rep.DetectedCoproc = ZMDCoprocName(ZMDCoprocNP2KCDNNFull)
		rep.SlotInferredBy = "none"
		if requireSlotBind {
			rep.Errors = append(rep.Errors, fmt.Sprintf("cannot infer NP2K slot for raw XM6NeuPro %q (%d B); include M1/M2/M0 or VEH/ANI in filename or pack to .ZMD with --slot", rep.Filename, len(raw)))
			finalizeAFModelVerdict(rep, false)
			return rep
		}
		rep.Valid = true
		finalizeAFModelVerdict(rep, false)
		return rep
	}

	// Format C1: Unpacked raw full PCNNP v2.1 container ("PCNNP\0\0\0").
	if IsPCNNPFull(raw) {
		rep.Format = "PCNNP_v2.1"
		rep.FormatClass = "Format C1 (PCNNP v2.1)"
		rep.PayloadOffset = 0
		rep.PayloadSize = uint32(len(raw))
		rep.PayloadCRC32 = crc32.ChecksumIEEE(raw)
		rep.PayloadCRC32Hex = fmt.Sprintf("0x%08x", rep.PayloadCRC32)
		pi, err := ParsePCNNPFull(raw)
		rep.PCNNP = pi
		if err != nil {
			// Still enforce Slot-5 filename lockout even if PCNNP header is malformed.
			if slot5, by, serr := InferIPUSlotFromFilenameOrSize(rep.Filename, uint32(len(raw)), true); serr != nil {
				setReportSlot(rep, slot5, by, ZMDCoprocName(ZMDCoprocIPUPCNNPFull))
				rep.BlockedSlot5 = true
				rep.Errors = append(rep.Errors, serr.Error())
			}
			rep.Errors = append(rep.Errors, err.Error())
			finalizeAFModelVerdict(rep, false)
			return rep
		}
		slot, inferredBy, serr := InferIPUSlotFromFilenameOrSize(rep.Filename, uint32(len(raw)), true)
		if serr != nil {
			setReportSlot(rep, slot, inferredBy, ZMDCoprocName(ZMDCoprocIPUPCNNPFull))
			rep.BlockedSlot5 = true
			rep.Errors = append(rep.Errors, serr.Error())
			finalizeAFModelVerdict(rep, false)
			return rep
		}
		if inferredBy != "none" {
			setReportSlot(rep, slot, inferredBy, ZMDCoprocName(ZMDCoprocIPUPCNNPFull))
			if uint32(len(raw)) > slot.MaxSlotCap {
				rep.Errors = append(rep.Errors, fmt.Sprintf("capacity overflow for IPU Slot %d (%s): payload(0x%x) exceeds max_slot_cap 0x%x",
					slot.Slot, slot.Alias, len(raw), slot.MaxSlotCap))
			}
			if pi.WorkBufSize > slot.WorkBufReq {
				rep.Errors = append(rep.Errors, fmt.Sprintf("IPU_PCNNP_FULL work_buf_size 0x%x exceeds IPU Slot %d (%s) budget 0x%x",
					pi.WorkBufSize, slot.Slot, slot.Alias, slot.WorkBufReq))
			}
			rep.Valid = len(rep.Errors) == 0
			finalizeAFModelVerdict(rep, slot.Expert)
			return rep
		}
		rep.DetectedEngine = "IPU"
		rep.DetectedCoproc = ZMDCoprocName(ZMDCoprocIPUPCNNPFull)
		rep.SlotInferredBy = "none"
		if requireSlotBind {
			rep.Errors = append(rep.Errors, fmt.Sprintf("cannot infer IPU slot for raw PCNNP v2.1 %q (%d B); include slot hint (e.g. 744, 754, 700, 740, 750, slot8) in filename or pack to .ZMD with --slot", rep.Filename, len(raw)))
			finalizeAFModelVerdict(rep, false)
			return rep
		}
		rep.Valid = true
		finalizeAFModelVerdict(rep, false)
		return rep
	}

	// Format C2: Unpacked raw CvAcc 16-bit LE command stream (starts 0x4080, ends 0x0000).
	if IsPCNNPCmd(raw) {
		rep.Format = "PCNNP_CMD"
		rep.FormatClass = "Format C2 (CvAcc Cmd)"
		rep.PayloadOffset = 0
		rep.PayloadSize = uint32(len(raw))
		rep.PayloadCRC32 = crc32.ChecksumIEEE(raw)
		rep.PayloadCRC32Hex = fmt.Sprintf("0x%08x", rep.PayloadCRC32)
		slot, inferredBy, serr := InferIPUSlotFromFilenameOrSize(rep.Filename, uint32(len(raw)), false)
		if serr != nil {
			setReportSlot(rep, slot, inferredBy, ZMDCoprocName(ZMDCoprocIPUPCNNPCmd))
			rep.BlockedSlot5 = true
			rep.Errors = append(rep.Errors, serr.Error())
			finalizeAFModelVerdict(rep, false)
			return rep
		}
		if inferredBy != "none" {
			setReportSlot(rep, slot, inferredBy, ZMDCoprocName(ZMDCoprocIPUPCNNPCmd))
			if uint64(slot.CmdOff)+uint64(len(raw)) > uint64(slot.MaxSlotCap) {
				rep.Errors = append(rep.Errors, fmt.Sprintf("capacity overflow for IPU Slot %d (%s): cmd_off(0x%x) + payload(0x%x) = 0x%x exceeds max_slot_cap 0x%x",
					slot.Slot, slot.Alias, slot.CmdOff, len(raw), uint64(slot.CmdOff)+uint64(len(raw)), slot.MaxSlotCap))
			}
			rep.Valid = len(rep.Errors) == 0
			finalizeAFModelVerdict(rep, slot.Expert)
			return rep
		}
		rep.DetectedEngine = "IPU"
		rep.DetectedCoproc = ZMDCoprocName(ZMDCoprocIPUPCNNPCmd)
		rep.SlotInferredBy = "none"
		if requireSlotBind {
			rep.Errors = append(rep.Errors, fmt.Sprintf("cannot infer IPU slot for raw CvAcc cmd stream %q (%d B); include slot hint (e.g. 744, 754, 700, 740, 750, slot8) in filename or pack to .ZMD with --slot", rep.Filename, len(raw)))
			finalizeAFModelVerdict(rep, false)
			return rep
		}
		rep.Valid = true
		finalizeAFModelVerdict(rep, false)
		return rep
	}

	rep.Format = "UNKNOWN"
	rep.FormatClass = "UNKNOWN"
	rep.Errors = append(rep.Errors, fmt.Sprintf("unrecognized model binary (%d B): expected ZMD1, Z8M1, XM6NeuPro, PCNNP v2.1, or CvAcc 0x4080..0x0000 stream", len(raw)))
	finalizeAFModelVerdict(rep, false)
	return rep
}

// InspectModelBytes inspects any supported Nikon Z 8 AF model binary format
// without filename context (preserving backward compatibility for raw buffer inspection).
func InspectModelBytes(raw []byte) *ModelInspectReport {
	return inspectAFModelBytes(raw, "", false)
}

// InspectAFModelBytes auto-classifies and validates a .ZMD v1 container or unpacked
// raw .BIN model (Format A Z8M1, Format B XM6NeuPro, Format C1 PCNNP v2.1, Format C2
// raw CvAcc cmd stream) with mod_af_model.c-exact filename-hint slot inference and
// unconditional hard Slot-5 (760 / 0x02F8 AE/AWB/ADL) lockout.
func InspectAFModelBytes(raw []byte, filename string) *ModelInspectReport {
	return inspectAFModelBytes(raw, filename, true)
}

// InspectAFModelFile reads and validates a .ZMD v1 or unpacked raw .BIN AF model file
// on disk matching firmware/nknmod/mod_af_model.c bit-for-bit. Returns a non-nil hard
// error unconditionally on IPU Slot 5 (760 / 0x02F8) or any failed validation gate,
// while also returning the populated ModelInspectReport whenever the file was read.
func InspectAFModelFile(path string) (*ModelInspectReport, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read AF model %s: %w", path, err)
	}
	rep := InspectAFModelBytes(raw, filepath.Base(path))
	rep.Path = path
	if rep.ZMD != nil {
		rep.ZMD.Path = path
	}
	if rep.BlockedSlot5 {
		return rep, fmt.Errorf("%s", slot5LockoutErrorMsg)
	}
	if !rep.Valid {
		return rep, fmt.Errorf("AF model validation failed (%s): %s", rep.Format, strings.Join(rep.Errors, "; "))
	}
	return rep, nil
}

// AFModelScanEntry holds one discovered .ZMD or .BIN candidate inside a card \NKNMDL\ folder.
type AFModelScanEntry struct {
	Filename string              `json:"filename"`
	Path     string              `json:"path"`
	Report   *ModelInspectReport `json:"report"`
}

// AFModelScanReport summarizes all .ZMD and unpacked raw .BIN files found in a directory.
type AFModelScanReport struct {
	Dir          string             `json:"dir"`
	TotalScanned int                `json:"total_scanned"`
	ValidCount   int                `json:"valid_count"`
	ExpertCount  int                `json:"expert_count"`
	BlockedCount int                `json:"blocked_count"`
	InvalidCount int                `json:"invalid_count"`
	Entries      []AFModelScanEntry `json:"entries"`
}

// ScanAFModelDir scans a card \NKNMDL\ directory for all .ZMD and unpacked raw .BIN
// AF model candidates (sorted case-insensitively like mod_af_model.c:afm_sort_cands)
// and records each file's detected format, slot, engine, CRC-32, and safety status.
func ScanAFModelDir(dir string) (*AFModelScanReport, error) {
	dents, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("scan AF model directory %s: %w", dir, err)
	}
	var names []string
	for _, de := range dents {
		if de.IsDir() {
			continue
		}
		name := de.Name()
		if name == "" || strings.HasPrefix(name, ".") {
			continue
		}
		ext := strings.ToLower(filepath.Ext(name))
		if ext != ".zmd" && ext != ".bin" {
			continue
		}
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		ui, uj := strings.ToUpper(names[i]), strings.ToUpper(names[j])
		if ui != uj {
			return ui < uj
		}
		return names[i] < names[j]
	})

	scanRep := &AFModelScanReport{Dir: dir}
	for _, name := range names {
		full := filepath.Join(dir, name)
		rep, ierr := InspectAFModelFile(full)
		if rep == nil {
			rep = &ModelInspectReport{
				Path:          full,
				Filename:      name,
				Format:        "UNKNOWN",
				FormatClass:   "UNKNOWN",
				Valid:         false,
				SafetyVerdict: AFModelSafetyRejected,
				Errors:        []string{ierr.Error()},
			}
		}
		scanRep.Entries = append(scanRep.Entries, AFModelScanEntry{
			Filename: name,
			Path:     full,
			Report:   rep,
		})
		scanRep.TotalScanned++
		switch rep.SafetyVerdict {
		case AFModelSafetySafe:
			scanRep.ValidCount++
		case AFModelSafetySafeExpert:
			scanRep.ValidCount++
			scanRep.ExpertCount++
		case AFModelSafetyBlockedSlot5:
			scanRep.BlockedCount++
		default:
			scanRep.InvalidCount++
		}
	}
	return scanRep, nil
}

// FormatAFModelInspect writes a concise human-readable AF model inspection report.
func FormatAFModelInspect(w io.Writer, rep *ModelInspectReport) {
	if w == nil || rep == nil {
		return
	}
	src := rep.Path
	if src == "" {
		src = rep.Filename
	}
	fmt.Fprintf(w, "AF Model [%s] (%s): %s (%d B)\n", rep.SafetyVerdict, rep.FormatClass, src, rep.FileSize)
	if rep.DetectedSlot != nil {
		fmt.Fprintf(w, "  Target Slot : %s Slot %d (%s / 0x%04x %s) [inferred=%s]\n",
			rep.DetectedEngine, *rep.DetectedSlot, rep.DetectedSlotAlias, rep.DetectedRPCOrMsg,
			rep.DetectedSlotName, rep.SlotInferredBy)
	} else if rep.DetectedEngine != "" {
		fmt.Fprintf(w, "  Target Slot : %s (unresolved; inferred=%s)\n", rep.DetectedEngine, rep.SlotInferredBy)
	}
	if rep.DetectedCoproc != "" {
		fmt.Fprintf(w, "  Engine/Kind : %s / %s\n", rep.DetectedEngine, rep.DetectedCoproc)
	}
	if rep.PayloadSize > 0 {
		fmt.Fprintf(w, "  Payload     : %d B (0x%x, file_off=0x%x)\n", rep.PayloadSize, rep.PayloadSize, rep.PayloadOffset)
	}
	if rep.ZMD != nil {
		h := rep.ZMD.Header
		if rep.ZMD.TargetSUBPPA != 0 {
			fmt.Fprintf(w, "  SUBP Dest   : %s + 0x%x (cap=0x%x, work=0x%x)\n",
				rep.ZMD.TargetSUBPPAHex, h.DstSubOffset, h.MaxSlotCap, h.WorkBufReq)
		}
		fmt.Fprintf(w, "  Metadata    : name=%q tag=%q author=%q ver=%q flags=0x%08x\n",
			h.DisplayName, h.ShortTag, h.Author, h.ModelVer, h.Flags)
		fmt.Fprintf(w, "  Header CRC  : header=%s computed=%s match=%v\n",
			h.HeaderCRC32Hex, rep.ZMD.ComputedHeaderCRCHex, rep.ZMD.HeaderCRCMatch)
		fmt.Fprintf(w, "  Payload CRC : header=%s computed=%s match=%v\n",
			h.PayloadCRC32Hex, rep.ZMD.ComputedPayloadCRCHex, rep.ZMD.PayloadCRCMatch)
		fmt.Fprintf(w, "  Compat Hash : %s  Input=%dx%dx%d(%s) Outputs=%d\n",
			h.CompatHash32Hex, h.InTensor.Width, h.InTensor.Height, h.InTensor.Channels, h.InTensor.DTypeStr, h.NumOutputs)
	} else {
		if rep.PayloadCRC32Hex != "" {
			fmt.Fprintf(w, "  Payload CRC : %s\n", rep.PayloadCRC32Hex)
		}
		if rep.Z8M1 != nil {
			z := rep.Z8M1
			fmt.Fprintf(w, "  Z8M1 Header : target_id=%d body_off=0x%x job_or_rev=0x%x hdr_crc=%s\n",
				z.TargetID, z.BodyOffsetOrFlags, z.JobIDOrRev, z.HeaderCRC32Hex)
		}
		if rep.XM6NeuPro != nil {
			n := rep.XM6NeuPro
			fmt.Fprintf(w, "  XM6NeuPro   : v%d.%d net=%q s1=0x%x s2=0x%x clusters=%d layers=%d unrelocated=%v\n",
				n.GeneratorMajor, n.GeneratorMinor, n.NetworkName, n.Section1Bytes, n.Section2Bytes,
				len(n.Clusters), n.TotalNeuProLayers, n.AllUnrelocated)
		}
		if rep.PCNNP != nil {
			p := rep.PCNNP
			fmt.Fprintf(w, "  PCNNP v%d.%d : cmd_off=0x%x cmd_sz=0x%x blob=0x%x ext=0x%x work=0x%x in=%d out=%d\n",
				p.VersionMajor, p.VersionMinor, p.CmdOffset, p.CmdSize, p.BlobSize, p.ExtWeightSize,
				p.WorkBufSize, len(p.Inputs), len(p.Outputs))
		}
	}
	fmt.Fprintf(w, "  Safety      : %s\n", rep.SafetyVerdict)
	for _, e := range rep.Errors {
		fmt.Fprintf(w, "  ERROR       : %s\n", e)
	}
}

// FormatAFModelScan writes a concise summary table of a scanned \NKNMDL\ directory.
func FormatAFModelScan(w io.Writer, scanRep *AFModelScanReport) {
	if w == nil || scanRep == nil {
		return
	}
	fmt.Fprintf(w, "Nikon Z 8 AF Model Folder Scan: %s\n", scanRep.Dir)
	if len(scanRep.Entries) == 0 {
		fmt.Fprintln(w, "  (no .ZMD or .BIN model files found)")
		return
	}
	fmt.Fprintf(w, "  %-28s %-12s %-14s %-10s %-10s %s\n",
		"FILE", "FORMAT", "TARGET", "PAYLOAD", "CRC-32", "SAFETY")
	for _, ent := range scanRep.Entries {
		r := ent.Report
		target := "-"
		if r.DetectedSlot != nil {
			target = fmt.Sprintf("%s/S%d(%s)", r.DetectedEngine, *r.DetectedSlot, r.DetectedSlotAlias)
			if r.DetectedEngine == "NP2K" {
				target = fmt.Sprintf("NP2K/%s", r.DetectedSlotAlias)
			}
		} else if r.DetectedEngine != "" {
			target = r.DetectedEngine + "/?"
		}
		payStr := fmt.Sprintf("%d B", r.PayloadSize)
		if r.PayloadSize == 0 {
			payStr = fmt.Sprintf("%d B", r.FileSize)
		}
		crcStr := r.PayloadCRC32Hex
		if crcStr == "" {
			crcStr = "-"
		}
		fmt.Fprintf(w, "  %-28s %-12s %-14s %-10s %-10s %s\n",
			ent.Filename, r.Format, target, payStr, crcStr, r.SafetyVerdict)
		for _, e := range r.Errors {
			fmt.Fprintf(w, "      -> %s\n", e)
		}
	}
	fmt.Fprintf(w, "Summary: scanned=%d valid=%d (expert=%d) blocked_slot5=%d rejected=%d\n",
		scanRep.TotalScanned, scanRep.ValidCount, scanRep.ExpertCount, scanRep.BlockedCount, scanRep.InvalidCount)
}

// ---------------- NKNEXT v1.0 / v1.1 (.NKX) Verification ----------------

// CBRSModeName returns the canonical mode label for unified CEVABRST.NKX ("CBRS").
func CBRSModeName(mode uint32) string {
	switch mode {
	case CBRSModeOpticsSingle, CBRSModeOptics1x:
		return "Optics 1x"
	case CBRSModeStack1x:
		return "1x"
	case CBRSModeSuperRes2x:
		return "2x"
	case CBRSModeHDRFusion:
		return "HDR"
	case CBRSModeLiveND:
		return "Live ND"
	case CBRSModeLiveComp:
		return "Live Composite"
	case CBRSModeLighten:
		return "Lighten"
	case CBRSModeDarken:
		return "Darken"
	case CBRSModeCrowdTrim:
		return "Crowd Trim"
	case CBRSModeFocusStack:
		return "Focus Stack"
	default:
		return fmt.Sprintf("mode_%d", mode)
	}
}

// FormatCBRSModeMask decodes a CEVABRST.NKX mode_mask (bits 1..8 = 0x1FE for v1.1.0,
// bits 1..10 = 0x7FE for v2.0.0 with Mode 9 Focus Stack & Mode 10 Optics 1x).
func FormatCBRSModeMask(mask uint32) []string {
	var out []string
	for m := CBRSModeStack1x; m <= CBRSModeMax; m++ {
		if mask&(1<<m) != 0 {
			out = append(out, CBRSModeName(m))
		}
	}
	return out
}

// NPUPModeName returns the canonical subject-injection mode label for NPUCSTM.NKX ("NPUP").
func NPUPModeName(mode uint32) string {
	switch mode {
	case NKNExtSubjOSDOnly:
		return "OSD"
	case NKNExtSubjAppend:
		return "APPEND"
	case NKNExtSubjReplace:
		return "REPLACE"
	default:
		return fmt.Sprintf("mode_%d", mode)
	}
}

// FormatNPUPModeMask decodes an NPUCSTM.NKX mode_mask (bits 0..2, 0x07).
func FormatNPUPModeMask(mask uint32) []string {
	var out []string
	for m := NKNExtSubjOSDOnly; m <= NKNExtSubjReplace; m++ {
		if mask&(1<<m) != 0 {
			out = append(out, NPUPModeName(m))
		}
	}
	return out
}

// CHDRModeName returns the canonical mode label for standalone CevaHDR ("CHDR").
func CHDRModeName(mode uint32) string {
	switch mode {
	case CHDRModeTonemap14b:
		return "Tonemap 14b"
	case CHDRModeLinear16b:
		return "Linear 16b"
	case CHDRModeExposureFuse:
		return "Exposure Fusion"
	default:
		return fmt.Sprintf("mode_%d", mode)
	}
}

// FormatCHDRModeMask decodes a CevaHDR mode_mask (bits 1..3, 0x0E).
func FormatCHDRModeMask(mask uint32) []string {
	var out []string
	for m := CHDRModeTonemap14b; m <= CHDRModeExposureFuse; m++ {
		if mask&(1<<m) != 0 {
			out = append(out, CHDRModeName(m))
		}
	}
	return out
}

// ScopModeName returns the canonical mode label for Real-Time Video Scopes ("SCOP").
func ScopModeName(mode uint32) string {
	switch mode {
	case ScopModeOff:
		return "Off"
	case ScopModeWaveform:
		return "Waveform"
	case ScopModeRGBParade:
		return "RGB Parade"
	case ScopModeVector:
		return "Vectorscope"
	case ScopModeFalseColor:
		return "False Color"
	case ScopModeWaveVec:
		return "Wave+Vector"
	case ScopModeFCFull:
		return "Full False Color"
	case ScopModeRawHeadroom:
		return "RAW Headroom"
	default:
		return fmt.Sprintf("mode_%d", mode)
	}
}

// FormatScopModeMask decodes an NKNSCOP.NKX mode_mask (v1.0: 0x3F, v1.1: 0x7F, v1.2: 0xFF).
func FormatScopModeMask(mask uint32) []string {
	var out []string
	for m := ScopModeOff; m <= ScopModeRawHeadroom; m++ {
		if mask&(1<<m) != 0 {
			out = append(out, ScopModeName(m))
		}
	}
	return out
}

// FullDetModeName returns the canonical mode label for Full-Frame Subject Detector ("FLDT").
func FullDetModeName(mode uint32) string {
	switch mode {
	case FullDetModeOff:
		return "Off"
	case FullDetModeAuto:
		return "Auto"
	case FullDetModePeople:
		return "People"
	case FullDetModeAnimal:
		return "Animal"
	case FullDetModeVehicle:
		return "Vehicle"
	case FullDetModeBird:
		return "Bird"
	case FullDetModeAirplane:
		return "Airplane"
	default:
		return fmt.Sprintf("mode_%d", mode)
	}
}

// FormatFullDetModeMask decodes a FULLDET.NKX mode_mask (bits 0..6, 0x7F).
func FormatFullDetModeMask(mask uint32) []string {
	var out []string
	for m := FullDetModeOff; m <= FullDetModeAirplane; m++ {
		if mask&(1<<m) != 0 {
			out = append(out, FullDetModeName(m))
		}
	}
	return out
}

// FpriModeName returns the canonical mode label for Face Priority AF ("FPRI").
func FpriModeName(mode uint32) string {
	switch mode {
	case FpriModeOff:
		return "Off"
	case FpriModeActive:
		return "Active"
	case FpriModeOSDOnly:
		return "OSD Only"
	default:
		return fmt.Sprintf("mode_%d", mode)
	}
}

// FormatFpriModeMask decodes a FACEPRIO.NKX mode_mask (bits 0..2, 0x07).
func FormatFpriModeMask(mask uint32) []string {
	var out []string
	for m := FpriModeOff; m <= FpriModeOSDOnly; m++ {
		if mask&(1<<m) != 0 {
			out = append(out, FpriModeName(m))
		}
	}
	return out
}

// SeyeModeName returns the canonical mode label for Universal Subject Eye AF ("SEYE").
func SeyeModeName(mode uint32) string {
	switch mode {
	case SeyeModeAuto:
		return "Auto"
	case SeyeModeHuman:
		return "Human"
	case SeyeModeAnimal:
		return "Animal"
	case SeyeModeBird:
		return "Bird"
	case SeyeModeVehicle:
		return "Vehicle"
	default:
		return fmt.Sprintf("mode_%d", mode)
	}
}

// FormatSeyeModeMask decodes a SUBJEYE.NKX mode_mask (bits 0..4, 0x1F).
func FormatSeyeModeMask(mask uint32) []string {
	var out []string
	for m := SeyeModeAuto; m <= SeyeModeVehicle; m++ {
		if mask&(1<<m) != 0 {
			out = append(out, SeyeModeName(m))
		}
	}
	return out
}

// FormatNKNExtModeMask decodes an extension's mode_mask using its 4CC extension ID.
func FormatNKNExtModeMask(extID, mask uint32) []string {
	switch extID {
	case NKNExtIDCevaBurst:
		return FormatCBRSModeMask(mask)
	case NKNExtIDNPUP, NKNExtIDPoseSkel:
		return FormatNPUPModeMask(mask)
	case NKNExtIDCevaHDR:
		return FormatCHDRModeMask(mask)
	case NKNExtIDScopes:
		return FormatScopModeMask(mask)
	case NKNExtIDFacePrio:
		return FormatFpriModeMask(mask)
	case NKNExtIDSubjEye:
		return FormatSeyeModeMask(mask)
	case NKNExtIDFullDet:
		return FormatFullDetModeMask(mask)
	default:
		var out []string
		for bit := uint32(0); bit < 32; bit++ {
			if mask&(1<<bit) != 0 {
				out = append(out, fmt.Sprintf("mode_%d", bit))
			}
		}
		return out
	}
}

// NKNExtProbeInfo mirrors the frozen 96-byte nkn_ext_probe_info_t returned by NKN_EXT_OP_PROBE.
type NKNExtProbeInfo struct {
	ABIVer          uint32   `json:"abi_ver"`
	ExtID           uint32   `json:"ext_id"`
	ExtIDASCII      string   `json:"ext_id_ascii"`
	ExtKind         uint32   `json:"ext_kind"`
	ExtKindName     string   `json:"ext_kind_name"`
	ExtFlags        uint32   `json:"ext_flags"`
	Flags           []string `json:"flags,omitempty"`
	ReqHostCaps     uint32   `json:"req_host_caps"`
	HostCaps        []string `json:"host_caps,omitempty"`
	MinScratchBytes uint32   `json:"min_scratch_bytes"`
	MaxModes        uint32   `json:"max_modes"`
	ModeMask        uint32   `json:"mode_mask"`
	ModeMaskHex     string   `json:"mode_mask_hex"`
	Modes           []string `json:"modes,omitempty"`
	DisplayName     string   `json:"display_name"`
	ShortTag        string   `json:"short_tag"`
	VersionStr      string   `json:"version_str"`
	CapsSummary     string   `json:"caps_summary"`
}

// EncodeNKNExtProbeInfo serializes p into the frozen 96-byte LE nkn_ext_probe_info_t wire format.
func EncodeNKNExtProbeInfo(p NKNExtProbeInfo) []byte {
	buf := make([]byte, NKNExtProbeInfoSize)
	le := binary.LittleEndian
	abiVer := p.ABIVer
	if abiVer == 0 {
		abiVer = uint32(NKNExtABIVer)
	}
	le.PutUint32(buf[0x00:0x04], abiVer)
	le.PutUint32(buf[0x04:0x08], p.ExtID)
	le.PutUint32(buf[0x08:0x0C], p.ExtKind)
	le.PutUint32(buf[0x0C:0x10], p.ExtFlags)
	le.PutUint32(buf[0x10:0x14], p.ReqHostCaps)
	le.PutUint32(buf[0x14:0x18], p.MinScratchBytes)
	le.PutUint32(buf[0x18:0x1C], p.MaxModes)
	le.PutUint32(buf[0x1C:0x20], p.ModeMask)
	copyASCIIField(buf[0x20:0x3C], p.DisplayName)
	copyASCIIField(buf[0x3C:0x44], p.ShortTag)
	copyASCIIField(buf[0x44:0x54], p.VersionStr)
	copyASCIIField(buf[0x54:0x60], p.CapsSummary)
	return buf
}

func popcountU32(v uint32) uint32 {
	var n uint32
	for v != 0 {
		v &= v - 1
		n++
	}
	return n
}

// DecodeNKNExtProbeInfo parses and validates a 96-byte LE nkn_ext_probe_info_t wire payload.
func DecodeNKNExtProbeInfo(raw []byte) (*NKNExtProbeInfo, error) {
	if len(raw) != NKNExtProbeInfoSize {
		return nil, fmt.Errorf("nkn_ext_probe_info_t length %d != %d", len(raw), NKNExtProbeInfoSize)
	}
	le := binary.LittleEndian
	abiVer := le.Uint32(raw[0x00:0x04])
	if abiVer != uint32(NKNExtABIVer) {
		return nil, fmt.Errorf("nkn_ext_probe_info_t unsupported abi_ver %d (want %d)", abiVer, NKNExtABIVer)
	}
	extID := le.Uint32(raw[0x04:0x08])
	extKind := le.Uint32(raw[0x08:0x0C])
	extFlags := le.Uint32(raw[0x0C:0x10])
	reqCaps := le.Uint32(raw[0x10:0x14])
	minScratch := le.Uint32(raw[0x14:0x18])
	maxModes := le.Uint32(raw[0x18:0x1C])
	modeMask := le.Uint32(raw[0x1C:0x20])
	if extID == 0 {
		return nil, fmt.Errorf("nkn_ext_probe_info_t ext_id is 0")
	}
	if extKind < NKNExtKindPBProcessor || extKind > NKNExtKindDiag {
		return nil, fmt.Errorf("nkn_ext_probe_info_t invalid ext_kind %d (want 1..5)", extKind)
	}
	if extFlags&^NKNExtFlagsValidMask != 0 {
		return nil, fmt.Errorf("nkn_ext_probe_info_t unknown ext_flags bits 0x%08x", extFlags&^NKNExtFlagsValidMask)
	}
	if reqCaps&^NKNHostCapV11Mask != 0 {
		return nil, fmt.Errorf("nkn_ext_probe_info_t unsupported req_host_caps bits 0x%08x", reqCaps&^NKNHostCapV11Mask)
	}
	if minScratch > NKNExtExtScratchSize {
		return nil, fmt.Errorf("nkn_ext_probe_info_t min_scratch_bytes %d exceeds %d B", minScratch, NKNExtExtScratchSize)
	}
	if modeMask != 0 && maxModes != popcountU32(modeMask) {
		return nil, fmt.Errorf("nkn_ext_probe_info_t max_modes (%d) != popcount(mode_mask 0x%08x) (%d)",
			maxModes, modeMask, popcountU32(modeMask))
	}
	return &NKNExtProbeInfo{
		ABIVer:          abiVer,
		ExtID:           extID,
		ExtIDASCII:      formatMagicASCII(extID),
		ExtKind:         extKind,
		ExtKindName:     NKNExtKindName(extKind),
		ExtFlags:        extFlags,
		Flags:           FormatNKNExtFlags(extFlags),
		ReqHostCaps:     reqCaps,
		HostCaps:        FormatNKNExtHostCaps(reqCaps),
		MinScratchBytes: minScratch,
		MaxModes:        maxModes,
		ModeMask:        modeMask,
		ModeMaskHex:     fmt.Sprintf("0x%08x", modeMask),
		Modes:           FormatNKNExtModeMask(extID, modeMask),
		DisplayName:     decodeCStrASCII(raw[0x20:0x3C]),
		ShortTag:        decodeCStrASCII(raw[0x3C:0x44]),
		VersionStr:      decodeCStrASCII(raw[0x44:0x54]),
		CapsSummary:     decodeCStrASCII(raw[0x54:0x60]),
	}, nil
}

// NKNExtKnownName returns the canonical product label for known 4CC extension IDs.
func NKNExtKnownName(extID uint32) string {
	switch extID {
	case NKNExtIDCevaBurst:
		return "CevaBurst"
	case NKNExtIDCevaHDR:
		return "CevaHDR"
	case NKNExtIDNPUP:
		return "NPU Custom Pipeline"
	case NKNExtIDPoseSkel:
		return "Pose Skeleton AF"
	case NKNExtIDScopes:
		return "Real-Time Video Scopes"
	case NKNExtIDFacePrio:
		return "Face Priority AF"
	case NKNExtIDSubjEye:
		return "Universal Subject Eye AF"
	case NKNExtIDFullDet:
		return "Full-Frame Subject Detector"
	default:
		return ""
	}
}

// NKNExtVerifyReport wraps InspectNKNExt with full v1.0/v1.1 ABI profile, decoded
// flags/caps, Wave-3B mode-mask/slot-policy metadata, Cave #1 exec/scratch budget
// headroom, and unknown-flag/capability checks.
type NKNExtVerifyReport struct {
	Path                string      `json:"path,omitempty"`
	Info                *NKNExtInfo `json:"info"`
	KnownExtName        string      `json:"known_ext_name,omitempty"`
	ABIProfile          string      `json:"abi_profile"`
	RequiresV11         bool        `json:"requires_v11"`
	OptionalV11UI       bool        `json:"optional_v11_ui,omitempty"`
	PersistentHook      bool        `json:"persistent_hook"`
	Flags               []string    `json:"flags"`
	UnknownFlags        uint32      `json:"unknown_flags,omitempty"`
	HostCaps            []string    `json:"host_caps"`
	UnknownHostCaps     uint32      `json:"unknown_host_caps,omitempty"`
	ExpectedModeCount   uint32      `json:"expected_mode_count,omitempty"`
	ExpectedModeMask    uint32      `json:"expected_mode_mask,omitempty"`
	ExpectedModeMaskHex string      `json:"expected_mode_mask_hex,omitempty"`
	SupportedModes      []string    `json:"supported_modes,omitempty"`
	SlotPolicy          string      `json:"slot_policy,omitempty"`
	EntryVA             uint64      `json:"entry_va"`
	EntryVAHex          string      `json:"entry_va_hex"`
	ExecBudgetBytes     uint32      `json:"exec_budget_bytes"`
	ExecHeadroomBytes   uint32      `json:"exec_headroom_bytes"`
	ScratchBudgetBytes  uint32      `json:"scratch_budget_bytes"`
	HeaderCRC32Hex      string      `json:"header_crc32_hex"`
	PayloadCRC32Hex     string      `json:"payload_crc32_hex"`
	Valid               bool        `json:"valid"`
	Errors              []string    `json:"errors,omitempty"`
}

// VerifyNKNExt validates an "NKNX" v1.0/v1.1 extension binary via InspectNKNExt,
// enforces defined Z 8 v3.12 v1.1 flags (0..5) and capabilities (0..13), and
// classifies Wave-3B unified CEVABRST.NKX ("CBRS" v1.1.0, 8 modes, mode_mask=0x1FE,
// PERSISTENT_HOOK) and NPUCSTM.NKX ("NPUP" v1.1, Slot-8 sandbox / Slot-5 locked).
func VerifyNKNExt(raw []byte) (*NKNExtVerifyReport, error) {
	info, err := InspectNKNExt(raw)
	if err != nil {
		return nil, err
	}
	h := info.Header
	reqV11 := (h.MinHostCaps & (NKNHostCapNPUCtrl | NKNHostCapUIIntervene)) != 0
	persistent := (h.Flags & NKNExtFlagPersistentHook) != 0
	abiProfile := "v1.0 (base host table 272 B, caps 0..11)"
	if reqV11 {
		abiProfile = "v1.1 (NPU_CTRL/UI_INTERVENE host table 368 B, caps 0..13)"
	}
	unkCaps := h.MinHostCaps &^ NKNHostCapV11Mask
	unkFlags := h.Flags &^ NKNExtFlagsValidMask
	knownName := NKNExtKnownName(h.ExtID)

	var (
		optV11UI  bool
		modeCount uint32
		modeMask  uint32
		modes     []string
		slotPol   string
		errs      []string
	)

	if unkCaps != 0 {
		errs = append(errs, fmt.Sprintf("NKNX min_host_caps 0x%08x requests unsupported capability bits 0x%08x outside Z 8 v3.12 v1.1 mask 0x%08x",
			h.MinHostCaps, unkCaps, NKNHostCapV11Mask))
	}
	if unkFlags != 0 {
		errs = append(errs, fmt.Sprintf("NKNX flags 0x%08x sets unsupported container flag bits 0x%08x outside Z 8 v3.12 v1.1 mask 0x%08x",
			h.Flags, unkFlags, NKNExtFlagsValidMask))
	}

	switch h.ExtID {
	case NKNExtIDCevaBurst:
		if h.ExtKind != NKNExtKindPBProcessor {
			errs = append(errs, fmt.Sprintf("CBRS extension must declare ext_kind=%d (pb_processor), got %d (%s)",
				NKNExtKindPBProcessor, h.ExtKind, h.ExtKindName))
		}
		isV11 := strings.HasPrefix(h.VersionStr, "1.1")
		isV2 := !isV11 && (strings.HasPrefix(h.VersionStr, "2.") || strings.HasPrefix(h.VersionStr, "1.2") || persistent)
		if isV2 {
			knownName = "CevaBurst Unified"
			modeCount = CBRSModeMax
			modeMask = CBRSUnifiedModeMask
			modes = FormatCBRSModeMask(CBRSUnifiedModeMask)
			if !reqV11 {
				optV11UI = true
				abiProfile = "v1.0 base (272 B, caps 0..11) + optional v1.1 UI (368 B, PERSISTENT_HOOK)"
			}
		} else if isV11 {
			knownName = "CevaBurst Unified"
			modeCount = CBRSV11ModeMax
			modeMask = CBRSV11ModeMask
			modes = FormatCBRSModeMask(CBRSV11ModeMask)
			if !reqV11 {
				optV11UI = true
				abiProfile = "v1.0 base (272 B, caps 0..11) + optional v1.1 UI (368 B, PERSISTENT_HOOK)"
			}
		} else {
			modeCount = 2
			modeMask = CBRSLegacyModeMask
			modes = FormatCBRSModeMask(CBRSLegacyModeMask)
		}
	case NKNExtIDCevaHDR:
		if h.ExtKind != NKNExtKindPBProcessor {
			errs = append(errs, fmt.Sprintf("CHDR extension must declare ext_kind=%d (pb_processor), got %d (%s)",
				NKNExtKindPBProcessor, h.ExtKind, h.ExtKindName))
		}
		modeCount = 3
		modeMask = CHDRModeMask
		modes = FormatCHDRModeMask(CHDRModeMask)
	case NKNExtIDNPUP:
		if h.ExtKind != NKNExtKindNPUPipeline {
			errs = append(errs, fmt.Sprintf("NPUP extension must declare ext_kind=%d (npu_pipeline), got %d (%s)",
				NKNExtKindNPUPipeline, h.ExtKind, h.ExtKindName))
		}
		if unkCaps == 0 && !reqV11 {
			errs = append(errs, fmt.Sprintf("NPUP extension requires NKNEXT v1.1 host capabilities (NPU_CTRL|UI_INTERVENE), got 0x%08x", h.MinHostCaps))
		}
		modeCount = NPUPModeCount
		modeMask = NPUPModeMask
		modes = FormatNPUPModeMask(NPUPModeMask)
		slotPol = NPUPSlotPolicyDesc
	case NKNExtIDPoseSkel:
		if h.ExtKind != NKNExtKindNPUPipeline {
			errs = append(errs, fmt.Sprintf("POSE extension must declare ext_kind=%d (npu_pipeline), got %d (%s)",
				NKNExtKindNPUPipeline, h.ExtKind, h.ExtKindName))
		}
		if unkCaps == 0 && !reqV11 {
			errs = append(errs, fmt.Sprintf("POSE extension requires NKNEXT v1.1 host capabilities (NPU_CTRL|UI_INTERVENE), got 0x%08x", h.MinHostCaps))
		}
		modeCount = PoseModeCount
		modeMask = PoseModeMask
		modes = FormatNPUPModeMask(PoseModeMask)
		slotPol = NPUPSlotPolicyDesc
	case NKNExtIDScopes:
		if h.ExtKind != NKNExtKindLVTool {
			errs = append(errs, fmt.Sprintf("SCOP extension must declare ext_kind=%d (lv_tool), got %d (%s)",
				NKNExtKindLVTool, h.ExtKind, h.ExtKindName))
		}
		if strings.HasPrefix(h.VersionStr, "1.0") {
			modeCount = ScopV10ModeCount
			modeMask = ScopV10ModeMask
		} else if strings.HasPrefix(h.VersionStr, "1.1") {
			modeCount = ScopV11ModeCount
			modeMask = ScopV11ModeMask
		} else {
			modeCount = ScopModeCount
			modeMask = ScopModeMask
		}
		modes = FormatScopModeMask(modeMask)
		if !reqV11 && persistent {
			optV11UI = true
			abiProfile = "v1.0 base (272 B, caps 0..11) + optional v1.1 UI (368 B, PERSISTENT_HOOK)"
		}
	case NKNExtIDFacePrio:
		if h.ExtKind != NKNExtKindNPUPipeline {
			errs = append(errs, fmt.Sprintf("FPRI extension must declare ext_kind=%d (npu_pipeline), got %d (%s)",
				NKNExtKindNPUPipeline, h.ExtKind, h.ExtKindName))
		}
		if unkCaps == 0 && !reqV11 {
			errs = append(errs, fmt.Sprintf("FPRI extension requires NKNEXT v1.1 host capabilities (NPU_CTRL|UI_INTERVENE), got 0x%08x", h.MinHostCaps))
		}
		modeCount = FpriModeCount
		modeMask = FpriModeMask
		modes = FormatFpriModeMask(FpriModeMask)
		slotPol = NPUPSlotPolicyDesc
	case NKNExtIDSubjEye:
		if h.ExtKind != NKNExtKindNPUPipeline {
			errs = append(errs, fmt.Sprintf("SEYE extension must declare ext_kind=%d (npu_pipeline), got %d (%s)",
				NKNExtKindNPUPipeline, h.ExtKind, h.ExtKindName))
		}
		if unkCaps == 0 && !reqV11 {
			errs = append(errs, fmt.Sprintf("SEYE extension requires NKNEXT v1.1 host capabilities (NPU_CTRL|UI_INTERVENE), got 0x%08x", h.MinHostCaps))
		}
		modeCount = SeyeModeCount
		modeMask = SeyeModeMask
		modes = FormatSeyeModeMask(SeyeModeMask)
		slotPol = NPUPSlotPolicyDesc
	case NKNExtIDFullDet:
		if h.ExtKind != NKNExtKindNPUPipeline {
			errs = append(errs, fmt.Sprintf("FLDT extension must declare ext_kind=%d (npu_pipeline), got %d (%s)",
				NKNExtKindNPUPipeline, h.ExtKind, h.ExtKindName))
		}
		if unkCaps == 0 && !reqV11 {
			errs = append(errs, fmt.Sprintf("FLDT extension requires NKNEXT v1.1 host capabilities (NPU_CTRL|UI_INTERVENE), got 0x%08x", h.MinHostCaps))
		}
		modeCount = FullDetModeCount
		modeMask = FullDetModeMask
		modes = FormatFullDetModeMask(FullDetModeMask)
		slotPol = NPUPSlotPolicyDesc
	}

	var modeMaskHex string
	if modeMask != 0 {
		modeMaskHex = fmt.Sprintf("0x%08x", modeMask)
	}
	rep := &NKNExtVerifyReport{
		Info:                info,
		KnownExtName:        knownName,
		ABIProfile:          abiProfile,
		RequiresV11:         reqV11,
		OptionalV11UI:       optV11UI,
		PersistentHook:      persistent,
		Flags:               FormatNKNExtFlags(h.Flags),
		UnknownFlags:        unkFlags,
		HostCaps:            FormatNKNExtHostCaps(h.MinHostCaps),
		UnknownHostCaps:     unkCaps,
		ExpectedModeCount:   modeCount,
		ExpectedModeMask:    modeMask,
		ExpectedModeMaskHex: modeMaskHex,
		SupportedModes:      modes,
		SlotPolicy:          slotPol,
		EntryVA:             h.LoadExecVA + uint64(h.EntryOff),
		EntryVAHex:          fmt.Sprintf("0x%016x", h.LoadExecVA+uint64(h.EntryOff)),
		ExecBudgetBytes:     NKNExtCodeMaxSize,
		ExecHeadroomBytes:   NKNExtCodeMaxSize - h.PayloadSize,
		ScratchBudgetBytes:  NKNExtExtScratchSize,
		HeaderCRC32Hex:      fmt.Sprintf("0x%08x", h.HeaderCRC32),
		PayloadCRC32Hex:     fmt.Sprintf("0x%08x", h.PayloadCRC32),
		Valid:               len(errs) == 0,
		Errors:              errs,
	}
	if len(errs) > 0 {
		return rep, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return rep, nil
}

// VerifyNKNExtFile reads and verifies an NKNEXT .NKX file on disk.
func VerifyNKNExtFile(path string) (*NKNExtVerifyReport, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read NKNEXT %s: %w", path, err)
	}
	rep, verr := VerifyNKNExt(raw)
	if rep != nil {
		rep.Path = path
	}
	return rep, verr
}

// FormatNKNExtVerifyReport prints a complete NKNEXT v1.0/v1.1 verification summary.
func FormatNKNExtVerifyReport(w io.Writer, rep *NKNExtVerifyReport, source string) {
	if w == nil || rep == nil || rep.Info == nil {
		return
	}
	h := rep.Info.Header
	status := "VERIFIED"
	if !rep.Valid {
		status = "FAILED"
	}
	fmt.Fprintf(w, "Nikon Z 8 NKNEXT [%s] (NKNX abi_v%d, %d B)\n", status, h.ABIVer, rep.Info.FileSize)
	if source != "" {
		fmt.Fprintf(w, "  File          : %s\n", source)
	}
	extLabel := fmt.Sprintf("%q (0x%08x)", h.ExtIDASCII, h.ExtID)
	if rep.KnownExtName != "" {
		extLabel += " — " + rep.KnownExtName
	}
	fmt.Fprintf(w, "  Ext ID / Kind : %s / %s (%d)\n", extLabel, h.ExtKindName, h.ExtKind)
	fmt.Fprintf(w, "  Display Name  : %q [%s] v%s\n", h.DisplayName, h.ShortTag, h.VersionStr)
	if h.Desc != "" {
		fmt.Fprintf(w, "  Description   : %s\n", h.Desc)
	}
	fmt.Fprintf(w, "  ABI Profile   : %s\n", rep.ABIProfile)
	if rep.ExpectedModeCount > 0 {
		fmt.Fprintf(w, "  Modes         : %d (mask=%s) [%s]\n",
			rep.ExpectedModeCount, rep.ExpectedModeMaskHex, strings.Join(rep.SupportedModes, " / "))
	}
	if rep.SlotPolicy != "" {
		fmt.Fprintf(w, "  Slot Policy   : %s\n", rep.SlotPolicy)
	}
	fmt.Fprintf(w, "  Target        : cam=0x%08x fw=0x%08x\n", h.TargetCamID, h.TargetFWVer)
	flagsStr := "none"
	if len(rep.Flags) > 0 {
		flagsStr = strings.Join(rep.Flags, "|")
	}
	capsStr := "none"
	if len(rep.HostCaps) > 0 {
		capsStr = strings.Join(rep.HostCaps, "|")
	}
	fmt.Fprintf(w, "  Flags         : 0x%08x [%s]\n", h.Flags, flagsStr)
	fmt.Fprintf(w, "  Min Host Caps : 0x%08x [%s]\n", h.MinHostCaps, capsStr)
	fmt.Fprintf(w, "  Load / Entry  : 0x%016x + 0x%x (entry_va=%s)\n", h.LoadExecVA, h.EntryOff, rep.EntryVAHex)
	fmt.Fprintf(w, "  Exec Budget   : %d / %d B (%.1f%% used, %d B headroom)\n",
		h.PayloadSize, rep.ExecBudgetBytes, float64(h.PayloadSize)*100.0/float64(rep.ExecBudgetBytes), rep.ExecHeadroomBytes)
	fmt.Fprintf(w, "  Scratch Req   : %d KiB (max %d B / 127.75 KiB)\n", h.MinScratchKB, rep.ScratchBudgetBytes)
	fmt.Fprintf(w, "  CRC-32        : header=%s payload=%s (%s)\n", rep.HeaderCRC32Hex, rep.PayloadCRC32Hex, status)
	if rep.Info.TrailingBytes > 0 {
		fmt.Fprintf(w, "  Trailing      : %d B\n", rep.Info.TrailingBytes)
	}
	for _, e := range rep.Errors {
		fmt.Fprintf(w, "  ERROR         : %s\n", e)
	}
}
