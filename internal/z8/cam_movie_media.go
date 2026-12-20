// SPDX-License-Identifier: Apache-2.0
// Clean-room Nikon Z 8 (v3.12) USB PTP Movie Recording Control (0x920A /
// 0x920B / 0x945C + 0x941C events) and On-Demand Standard PTP Card Media
// Enumeration & Pull (0x1004 / 0x1007 / 0x1008 / 0x1009).
//
// IMPORTANT: Standard PTP catalog opcodes (0x1004/0x1007/0x1008/0x1009) are
// ONLY invoked when callers explicitly call ListCardMedia or PullMediaObject,
// never during normal USB session open.
package z8

import (
	"encoding/binary"
	"fmt"
	"io"
	"sort"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

// Binary-verified Nikon Z 8 v3.12 movie recording and mode switch PTP opcodes.
const (
	OpStartMovieRecInCard uint16 = 0x920A // dir=0, 0 params
	OpEndMovieRecInCard   uint16 = 0x920B // dir=0, 0 params
	OpChangeAppMode       uint16 = 0x9435 // dir=0, 1 param: 1=Application/MovieRec enabled (clears prohibit 0x4000), 0=Off
	OpChangeCameraModeEx  uint16 = 0x945C // dir=0, 1 param: 0=Still, 3=Movie
	PropLiveViewSelector  uint32 = 0x0000D1A6 // UINT8 RW (in Host Mode): 0=Still, 1=Movie

	CamModeStill uint32 = 0
	CamModeMovie uint32 = 3

	// PTP Event codes for movie recording observed on Z 8 0x941C GetEventEx.
	EvtObjectAdded            uint16 = 0x4002
	EvtMovieRecordStarted     uint16 = 0xC10A
	EvtMovieRecordInterrupted uint16 = 0xC10B
	EvtStartMovieRecInCardAck uint16 = 0xC10C
	EvtMovieRecordComplete    uint16 = 0xC10D

	// Standard PTP ObjectFormat codes observed on Nikon Z 8 cards.
	ObjFmtAssociation uint16 = 0x3001
	ObjFmtMOV         uint16 = 0x300D
	ObjFmtEXIFJPEG    uint16 = 0x3801
	ObjFmtTIFF        uint16 = 0x380D
	ObjFmtUndefined   uint16 = 0x3000
	ObjFmtEXIFRaw     uint16 = 0x3800
	ObjFmtHEIF        uint16 = 0x3812
	ObjFmtMP4         uint16 = 0xB982
)

// ChangeCameraModeEx switches camera shooting mode via 0x945C (0=Still, 3=Movie, etc.).
func ChangeCameraModeEx(sess transport.Session, b *cmds.Builder, mode uint32) error {
	res, err := sess.Exec(ptpNoDataCmd(b, OpChangeCameraModeEx, mode))
	if err != nil {
		return fmt.Errorf("0x945C ChangeCameraModeEx(%d) transport: %w", mode, err)
	}
	if !res.OK {
		return fmt.Errorf("0x945C ChangeCameraModeEx(%d) rejected: %s", mode, res.String())
	}
	return nil
}

// MovieRecOpts configures a live card movie recording via 0x920A / 0x920B.
type MovieRecOpts struct {
	Duration        time.Duration // recording hold duration (default 2s)
	SwitchToMovie   bool          // call 0x90C2(1) + 0x945C(3) before recording
	RestoreToStill  bool          // call 0x945C(0) after recording completes
	CompleteTimeout time.Duration // timeout waiting for 0xC10D after 0x920B (default 10s)
	PollInterval    time.Duration // 0x941C event poll interval (default 100ms)
	Progress        io.Writer
	// AfterStartHook is an optional callback invoked while recording is active
	// (used in tests to verify defer-guaranteed 0x920B stop on failure).
	AfterStartHook func() error
}

// MovieRecResult summarizes a completed or interrupted card movie recording.
type MovieRecResult struct {
	CapturedAt     string       `json:"captured_at"`
	DurationMs     int64        `json:"duration_ms"`
	ElapsedMs      int64        `json:"elapsed_ms"`
	SwitchedToMov  bool         `json:"switched_to_movie"`
	StartedAck     bool         `json:"started_ack"`
	StoppedOK      bool         `json:"stopped_ok"`
	CompletedEvent bool         `json:"completed_event"`
	Interrupted    bool         `json:"interrupted,omitempty"`
	InterruptParam uint32       `json:"interrupt_param,omitempty"`
	AddedHandles   []uint32     `json:"added_handles,omitempty"`
	Events         []PTPEventEx `json:"events,omitempty"`
}

// RecordMovie triggers a live movie recording on card via 0x920A StartMovieRecInCard,
// installs an unconditional defer calling 0x920B EndMovieRecInCard, polls 0x941C events
// (0xC10A/0xC10C/0xC10B) during recording, stops via 0x920B, and waits for 0xC10D
// MovieRecordComplete (or timeout).
func RecordMovie(sess transport.Session, b *cmds.Builder, opts MovieRecOpts) (res *MovieRecResult, retErr error) {
	dur := opts.Duration
	if dur <= 0 {
		dur = 2 * time.Second
	}
	compTimeout := opts.CompleteTimeout
	if compTimeout <= 0 {
		compTimeout = 10 * time.Second
	}
	poll := opts.PollInterval
	if poll <= 0 {
		poll = 100 * time.Millisecond
	}

	t0 := time.Now()
	res = &MovieRecResult{
		CapturedAt:    t0.UTC().Format(time.RFC3339),
		DurationMs:    dur.Milliseconds(),
		SwitchedToMov: opts.SwitchToMovie,
	}

	if opts.SwitchToMovie {
		if err := SetHostMode(sess, b, true); err != nil {
			return res, fmt.Errorf("movie host-mode(1): %w", err)
		}
		appModeOn := false
		if ar, aerr := sess.Exec(ptpNoDataCmd(b, OpChangeAppMode, 1)); aerr == nil && ar.OK {
			appModeOn = true
			if opts.Progress != nil {
				fmt.Fprintf(opts.Progress, "[movie] 0x9435(1) ApplicationMode=1 OK\n")
			}
		} else if opts.Progress != nil {
			fmt.Fprintf(opts.Progress, "[movie] 0x9435(1) note: err=%v %s\n", aerr, ar.String())
		}
		usedSelector := false
		selErr := SetDevicePropU8(sess, b, PropLiveViewSelector, 1)
		if selErr != nil {
			// If LiveView was already open in Still mode, stop LV once before switching 0xD1A6.
			_ = StopLiveView(sess, b)
			time.Sleep(150 * time.Millisecond)
			selErr = SetDevicePropU8(sess, b, PropLiveViewSelector, 1)
		}
		if selErr == nil {
			usedSelector = true
			if opts.Progress != nil {
				fmt.Fprintf(opts.Progress, "[movie] 0xD1A6 LiveViewSelector=1 (Movie) OK\n")
			}
		} else {
			if opts.Progress != nil {
				fmt.Fprintf(opts.Progress, "[movie] 0xD1A6=1 rejected (%v), trying 0x945C(3)...\n", selErr)
			}
			if err2 := ChangeCameraModeEx(sess, b, CamModeMovie); err2 != nil {
				if appModeOn {
					_, _ = sess.Exec(ptpNoDataCmd(b, OpChangeAppMode, 0))
				}
				return res, fmt.Errorf("movie switch (0xD1A6=%v; 0x945C=%v)", selErr, err2)
			}
			if opts.Progress != nil {
				fmt.Fprintf(opts.Progress, "[movie] 0x945C(3) OK\n")
			}
		}
		if err := StartLiveView(sess, b); err != nil {
			if usedSelector && opts.RestoreToStill {
				_ = SetDevicePropU8(sess, b, PropLiveViewSelector, 0)
			}
			if appModeOn {
				_, _ = sess.Exec(ptpNoDataCmd(b, OpChangeAppMode, 0))
			}
			return res, fmt.Errorf("movie StartLiveView: %w", err)
		}
		defer func() {
			_ = StopLiveView(sess, b)
			if opts.RestoreToStill {
				if usedSelector {
					_ = SetDevicePropU8(sess, b, PropLiveViewSelector, 0)
				} else {
					_ = ChangeCameraModeEx(sess, b, CamModeStill)
				}
			}
			if appModeOn {
				_, _ = sess.Exec(ptpNoDataCmd(b, OpChangeAppMode, 0))
			}
		}()
		// Poll 0x90C8 DeviceReady until Movie LiveView pipeline finishes mode switch.
		if poll >= 20*time.Millisecond {
			readyEnd := time.Now().Add(3 * time.Second)
			for time.Now().Before(readyEnd) {
				rr, rerr := sess.Exec(ptpNoDataCmd(b, OpDeviceReady))
				if rerr == nil && rr.OK {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			time.Sleep(300 * time.Millisecond)
		}
	}

	// Start card movie recording via 0x920A (dir=0, 0 params).
	sr, err := sess.Exec(ptpNoDataCmd(b, OpStartMovieRecInCard))
	if err != nil {
		res.ElapsedMs = time.Since(t0).Milliseconds()
		return res, fmt.Errorf("0x920A StartMovieRecInCard transport: %w", err)
	}
	if !sr.OK {
		res.ElapsedMs = time.Since(t0).Milliseconds()
		return res, fmt.Errorf("0x920A StartMovieRecInCard rejected: %s", sr.String())
	}

	// Guarantee 0x920B EndMovieRecInCard in defer even if polling or hook fails!
	stopped := false
	stopRec := func() error {
		if stopped {
			return nil
		}
		stopped = true
		er, eerr := sess.Exec(ptpNoDataCmd(b, OpEndMovieRecInCard))
		if eerr != nil {
			return fmt.Errorf("0x920B EndMovieRecInCard transport: %w", eerr)
		}
		if !er.OK {
			return fmt.Errorf("0x920B EndMovieRecInCard rejected: %s", er.String())
		}
		res.StoppedOK = true
		return nil
	}
	defer func() {
		if serr := stopRec(); serr != nil && retErr == nil {
			retErr = serr
		}
		res.ElapsedMs = time.Since(t0).Milliseconds()
	}()

	if opts.Progress != nil {
		fmt.Fprintf(opts.Progress, "[movie] 0x920A recording started (target=%s)\n", dur)
	}

	pollEvents := func() ([]PTPEventEx, error) {
		evRes, eerr := sess.Exec(ptpReadCmd(b, OpGetEventEx, 0))
		if eerr != nil {
			return nil, eerr
		}
		if !evRes.OK {
			if evRes.Code == ptp.RCDeviceBusy {
				return nil, nil
			}
			return nil, fmt.Errorf("0x941C GetEventEx rejected: %s", evRes.String())
		}
		if len(evRes.Data) < 4 {
			return nil, nil
		}
		return DecodeEventsEx(evRes.Data)
	}

	recordEnd := time.Now().Add(dur)
	for time.Now().Before(recordEnd) {
		evs, perr := pollEvents()
		if perr != nil {
			return res, perr
		}
		for _, ev := range evs {
			res.Events = append(res.Events, ev)
			switch ev.Code {
			case EvtMovieRecordStarted, EvtStartMovieRecInCardAck:
				res.StartedAck = true
			case EvtMovieRecordComplete:
				res.CompletedEvent = true
			case EvtObjectAdded:
				if len(ev.Params) > 0 && ev.Params[0] != 0 {
					res.AddedHandles = append(res.AddedHandles, ev.Params[0])
				}
			case EvtMovieRecordInterrupted:
				res.Interrupted = true
				if len(ev.Params) > 0 {
					res.InterruptParam = ev.Params[0]
				}
				return res, fmt.Errorf("movie recording interrupted by 0xC10B (param=0x%x)", res.InterruptParam)
			}
		}
		rem := time.Until(recordEnd)
		if rem <= 0 {
			break
		}
		if rem < poll {
			time.Sleep(rem)
		} else {
			time.Sleep(poll)
		}
	}

	if opts.AfterStartHook != nil {
		if herr := opts.AfterStartHook(); herr != nil {
			return res, herr
		}
	}

	if err := stopRec(); err != nil {
		return res, err
	}
	if opts.Progress != nil {
		fmt.Fprintf(opts.Progress, "[movie] 0x920B stop sent; waiting for 0xC10D MovieRecordComplete...\n")
	}

	// Poll 0x941C until 0xC10D MovieRecordComplete or CompleteTimeout.
	compDeadline := time.Now().Add(compTimeout)
	for !res.CompletedEvent && time.Now().Before(compDeadline) {
		evs, perr := pollEvents()
		if perr != nil {
			return res, perr
		}
		for _, ev := range evs {
			res.Events = append(res.Events, ev)
			switch ev.Code {
			case EvtMovieRecordComplete:
				res.CompletedEvent = true
			case EvtObjectAdded:
				if len(ev.Params) > 0 && ev.Params[0] != 0 {
					res.AddedHandles = append(res.AddedHandles, ev.Params[0])
				}
			case EvtMovieRecordInterrupted:
				res.Interrupted = true
				if len(ev.Params) > 0 {
					res.InterruptParam = ev.Params[0]
				}
			}
		}
		if res.CompletedEvent {
			break
		}
		time.Sleep(poll)
	}
	res.ElapsedMs = time.Since(t0).Milliseconds()
	return res, nil
}

// ============================================================================
// Standard PTP Card Media Enumeration & Pull (0x1004/0x1007/0x1008/0x1009)
// ============================================================================

// CardMediaObject describes one file discovered via standard PTP GetObjectInfo (0x1008).
type CardMediaObject struct {
	Handle       uint32 `json:"handle"`
	HandleHex    string `json:"handle_hex"`
	StorageID    uint32 `json:"storage_id"`
	StorageHex   string `json:"storage_id_hex"`
	FormatCode   uint16 `json:"format_code"`
	FormatName   string `json:"format_name"`
	Size         uint32 `json:"size"`
	Width        uint32 `json:"width,omitempty"`
	Height       uint32 `json:"height,omitempty"`
	BitDepth     uint32 `json:"bit_depth,omitempty"`
	ParentObject uint32 `json:"parent_object,omitempty"`
	Filename     string `json:"filename"`
	CaptureDate  string `json:"capture_date,omitempty"`
	ModDate      string `json:"mod_date,omitempty"`
}

// PTPObjectFormatName returns a readable label for common PTP ObjectFormat codes.
func PTPObjectFormatName(code uint16) string {
	switch code {
	case ObjFmtAssociation:
		return "DIR"
	case ObjFmtEXIFJPEG:
		return "JPEG"
	case ObjFmtEXIFRaw, ObjFmtTIFF:
		return "NEF/TIFF"
	case ObjFmtHEIF:
		return "HEIF"
	case ObjFmtMOV:
		return "MOV"
	case ObjFmtMP4:
		return "MP4"
	case ObjFmtUndefined:
		return "RAW/BIN"
	default:
		return fmt.Sprintf("0x%04X", code)
	}
}

func decodePTPU32Array(raw []byte) ([]uint32, error) {
	if len(raw) < 4 {
		return nil, fmt.Errorf("PTP u32 array too short: %dB < 4B", len(raw))
	}
	le := binary.LittleEndian
	cnt := int(le.Uint32(raw[0:4]))
	avail := (len(raw) - 4) / 4
	if cnt > avail {
		cnt = avail
	}
	out := make([]uint32, cnt)
	for i := 0; i < cnt; i++ {
		out[i] = le.Uint32(raw[4+i*4 : 8+i*4])
	}
	return out, nil
}

func decodePTPStringAdvance(raw []byte, off int) (string, int) {
	if off >= len(raw) {
		return "", off
	}
	n := int(raw[off])
	nextOff := off + 1 + n*2
	if n == 0 || nextOff > len(raw) {
		if nextOff > len(raw) {
			nextOff = len(raw)
		}
		return "", nextOff
	}
	s, err := ptp.DecodePTPString(raw[off:nextOff])
	if err != nil {
		return "", nextOff
	}
	return s, nextOff
}

// EncodePTPObjectInfo serializes a CardMediaObject into a standard ISO 15740 ObjectInfo dataset.
func EncodePTPObjectInfo(obj CardMediaObject) []byte {
	hdr := make([]byte, 0x34)
	le := binary.LittleEndian
	le.PutUint32(hdr[0x00:0x04], obj.StorageID)
	le.PutUint16(hdr[0x04:0x06], obj.FormatCode)
	le.PutUint32(hdr[0x08:0x0C], obj.Size)
	le.PutUint32(hdr[0x1A:0x1E], obj.Width)
	le.PutUint32(hdr[0x1E:0x22], obj.Height)
	le.PutUint32(hdr[0x22:0x26], obj.BitDepth)
	le.PutUint32(hdr[0x26:0x2A], obj.ParentObject)
	out := append(hdr, ptp.EncodePTPString(obj.Filename)...)
	out = append(out, ptp.EncodePTPString(obj.CaptureDate)...)
	out = append(out, ptp.EncodePTPString(obj.ModDate)...)
	out = append(out, ptp.EncodePTPString("")...) // Keywords
	return out
}

// DecodePTPObjectInfo parses a standard ISO 15740 0x1008 GetObjectInfo response payload.
func DecodePTPObjectInfo(handle uint32, raw []byte) (CardMediaObject, error) {
	if len(raw) < 0x34 {
		return CardMediaObject{}, fmt.Errorf("0x1008 ObjectInfo(0x%08x) too short: %dB < 52B", handle, len(raw))
	}
	le := binary.LittleEndian
	storageID := le.Uint32(raw[0x00:0x04])
	fmtCode := le.Uint16(raw[0x04:0x06])
	obj := CardMediaObject{
		Handle:       handle,
		HandleHex:    fmt.Sprintf("0x%08x", handle),
		StorageID:    storageID,
		StorageHex:   fmt.Sprintf("0x%08x", storageID),
		FormatCode:   fmtCode,
		FormatName:   PTPObjectFormatName(fmtCode),
		Size:         le.Uint32(raw[0x08:0x0C]),
		Width:        le.Uint32(raw[0x1A:0x1E]),
		Height:       le.Uint32(raw[0x1E:0x22]),
		BitDepth:     le.Uint32(raw[0x22:0x26]),
		ParentObject: le.Uint32(raw[0x26:0x2A]),
	}
	off := 0x34
	obj.Filename, off = decodePTPStringAdvance(raw, off)
	obj.CaptureDate, off = decodePTPStringAdvance(raw, off)
	obj.ModDate, _ = decodePTPStringAdvance(raw, off)
	return obj, nil
}

// ListCardMedia enumerates card media objects via standard PTP 0x1004/0x1007/0x1008.
// When limit > 0, returns at most the newest `limit` non-directory media files (sorted newest-last).
func ListCardMedia(sess transport.Session, b *cmds.Builder, limit int) ([]CardMediaObject, error) {
	stRes, err := sess.Exec(ptpReadCmd(b, ptp.OCGetStorageIDs))
	if err != nil {
		return nil, fmt.Errorf("0x1004 GetStorageIDs transport: %w", err)
	}
	if !stRes.OK {
		return nil, fmt.Errorf("0x1004 GetStorageIDs rejected: %s", stRes.String())
	}
	storages, err := decodePTPU32Array(stRes.Data)
	if err != nil {
		return nil, fmt.Errorf("0x1004 GetStorageIDs decode: %w", err)
	}

	type handleRef struct {
		storage uint32
		handle  uint32
	}
	var refs []handleRef
	for _, sid := range storages {
		hRes, herr := sess.Exec(ptpReadCmd(b, ptp.OCGetObjectHandles, sid, 0, 0))
		if herr != nil {
			return nil, fmt.Errorf("0x1007 GetObjectHandles(0x%08x) transport: %w", sid, herr)
		}
		if !hRes.OK {
			// Skip empty/unavailable secondary slots cleanly if other slots succeed.
			continue
		}
		handles, derr := decodePTPU32Array(hRes.Data)
		if derr != nil {
			return nil, fmt.Errorf("0x1007 GetObjectHandles(0x%08x) decode: %w", sid, derr)
		}
		for _, h := range handles {
			refs = append(refs, handleRef{storage: sid, handle: h})
		}
	}
	// Sort by low 24-bit chronological object index (Nikon packs format class in top byte:
	// 0x29=JPG, 0x39=NEF, 0x61=MP4, 0x69=HIF, 0x71=NEV), tie-breaking by full handle.
	sort.Slice(refs, func(i, j int) bool {
		ai, aj := refs[i].handle&0x00FFFFFF, refs[j].handle&0x00FFFFFF
		if ai != aj {
			return ai < aj
		}
		return refs[i].handle < refs[j].handle
	})

	// Scan from newest handles backwards so --limit N avoids fetching ObjectInfo for thousands of older files.
	var picked []CardMediaObject
	for i := len(refs) - 1; i >= 0; i-- {
		if limit > 0 && len(picked) >= limit {
			break
		}
		h := refs[i].handle
		infoRes, ierr := sess.Exec(ptpReadCmd(b, ptp.OCGetObjectInfo, h))
		if ierr != nil {
			return nil, fmt.Errorf("0x1008 GetObjectInfo(0x%08x) transport: %w", h, ierr)
		}
		if !infoRes.OK {
			continue
		}
		obj, derr := DecodePTPObjectInfo(h, infoRes.Data)
		if derr != nil {
			continue
		}
		if obj.FormatCode == ObjFmtAssociation {
			continue // skip directory associations
		}
		if obj.StorageID == 0 {
			obj.StorageID = refs[i].storage
			obj.StorageHex = fmt.Sprintf("0x%08x", obj.StorageID)
		}
		picked = append(picked, obj)
	}
	// Reverse back into chronological (ascending handle) order so newest file is last.
	for i, j := 0, len(picked)-1; i < j; i, j = i+1, j-1 {
		picked[i], picked[j] = picked[j], picked[i]
	}
	return picked, nil
}

// PullMediaObject downloads one card media object by handle via standard PTP 0x1009 GetObject.
func PullMediaObject(sess transport.Session, b *cmds.Builder, handle uint32) ([]byte, error) {
	if handle == 0 {
		return nil, fmt.Errorf("0x1009 GetObject requires non-zero handle")
	}
	res, err := sess.Exec(ptpReadCmd(b, ptp.OCGetObject, handle))
	if err != nil {
		return nil, fmt.Errorf("0x1009 GetObject(0x%08x) transport: %w", handle, err)
	}
	if !res.OK {
		return nil, fmt.Errorf("0x1009 GetObject(0x%08x) rejected: %s", handle, res.String())
	}
	return append([]byte(nil), res.Data...), nil
}
