// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

func encodeEventExPacket(evs ...PTPEventEx) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(evs)))
	for _, ev := range evs {
		_ = binary.Write(&buf, binary.LittleEndian, ev.Code)
		_ = binary.Write(&buf, binary.LittleEndian, uint16(len(ev.Params)))
		for _, p := range ev.Params {
			_ = binary.Write(&buf, binary.LittleEndian, p)
		}
	}
	return buf.Bytes()
}

func encodePTPU32Array(vals ...uint32) []byte {
	buf := make([]byte, 4+len(vals)*4)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(len(vals)))
	for i, v := range vals {
		binary.LittleEndian.PutUint32(buf[4+i*4:8+i*4], v)
	}
	return buf
}

type mockMovieMediaSession struct {
	ops          []recordedOp
	events       [][]byte
	eventIdx     int
	storages     []uint32
	handlesBySid map[uint32][]uint32
	objInfos     map[uint32]CardMediaObject
	objBlobs     map[uint32][]byte
}

func (m *mockMovieMediaSession) Close() error { return nil }

func (m *mockMovieMediaSession) Exec(c cmds.Command) (transport.Result, error) {
	m.ops = append(m.ops, recordedOp{
		code:   c.Wire.Code,
		params: append([]uint32(nil), c.Wire.Params...),
		data:   append([]byte(nil), c.Data...),
	})
	switch c.Wire.Code {
	case OpGetEventEx:
		if m.eventIdx < len(m.events) {
			ev := m.events[m.eventIdx]
			m.eventIdx++
			return transport.Result{OK: true, Code: ptp.RCOK, Data: ev}, nil
		}
		return transport.Result{OK: true, Code: ptp.RCOK, Data: make([]byte, 4)}, nil
	case ptp.OCGetStorageIDs:
		return transport.Result{OK: true, Code: ptp.RCOK, Data: encodePTPU32Array(m.storages...)}, nil
	case ptp.OCGetObjectHandles:
		sid := c.Wire.Params[0]
		return transport.Result{OK: true, Code: ptp.RCOK, Data: encodePTPU32Array(m.handlesBySid[sid]...)}, nil
	case ptp.OCGetObjectInfo:
		h := c.Wire.Params[0]
		if info, ok := m.objInfos[h]; ok {
			return transport.Result{OK: true, Code: ptp.RCOK, Data: EncodePTPObjectInfo(info)}, nil
		}
		return transport.Result{OK: false, Code: 0x2009}, nil
	case ptp.OCGetObject:
		h := c.Wire.Params[0]
		if blob, ok := m.objBlobs[h]; ok {
			return transport.Result{OK: true, Code: ptp.RCOK, Data: append([]byte(nil), blob...)}, nil
		}
		return transport.Result{OK: false, Code: 0x2009}, nil
	default:
		return transport.Result{OK: true, Code: ptp.RCOK}, nil
	}
}

func TestRecordMovieSuccessAndDeferGuaranteedStop(t *testing.T) {
	// 1. Happy path with SwitchToMovie + RestoreToStill + 0xC10C/0xC10A/0xC10D/0x4002 events.
	m := &mockMovieMediaSession{
		events: [][]byte{
			encodeEventExPacket(PTPEventEx{Code: EvtStartMovieRecInCardAck}, PTPEventEx{Code: EvtMovieRecordStarted}),
			encodeEventExPacket(PTPEventEx{Code: EvtObjectAdded, Params: []uint32{0x10000042}}, PTPEventEx{Code: EvtMovieRecordComplete}),
		},
	}
	res, err := RecordMovie(m, &cmds.Builder{}, MovieRecOpts{
		Duration:        15 * time.Millisecond,
		SwitchToMovie:   true,
		RestoreToStill:  true,
		CompleteTimeout: 500 * time.Millisecond,
		PollInterval:    5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("RecordMovie: %v", err)
	}
	if !res.StartedAck || !res.StoppedOK || !res.CompletedEvent || len(res.AddedHandles) != 1 || res.AddedHandles[0] != 0x10000042 {
		t.Fatalf("RecordMovie result unexpected: %+v", res)
	}
	// Verify opcode sequence includes 0x90C2(1) -> 0x9435(1) -> 0x1016(0xD1A6=1) -> 0x9201 -> 0x920A -> 0x920B -> 0x9202 -> 0x1016(0xD1A6=0) -> 0x9435(0).
	var seq []uint16
	for _, op := range m.ops {
		if op.code != OpGetEventEx {
			seq = append(seq, op.code)
		}
	}
	wantSeq := []uint16{OpChangeCameraMode, OpChangeAppMode, ptp.OCSetDevicePropValue, OpStartLiveView, OpStartMovieRecInCard, OpEndMovieRecInCard, OpEndLiveView, ptp.OCSetDevicePropValue, OpChangeAppMode}
	if len(seq) != len(wantSeq) {
		t.Fatalf("opcode seq=%x want %x", seq, wantSeq)
	}
	for i := range wantSeq {
		if seq[i] != wantSeq[i] {
			t.Fatalf("seq[%d]=0x%04x want 0x%04x", i, seq[i], wantSeq[i])
		}
	}

	// 2. Mid-recording hook error MUST still issue 0x920B EndMovieRecInCard via defer!
	m2 := &mockMovieMediaSession{}
	_, err = RecordMovie(m2, &cmds.Builder{}, MovieRecOpts{
		Duration:     5 * time.Millisecond,
		PollInterval: 2 * time.Millisecond,
		AfterStartHook: func() error {
			return errors.New("simulated mid-rec failure")
		},
	})
	if err == nil || !strings.Contains(err.Error(), "simulated mid-rec failure") {
		t.Fatalf("expected hook error, got %v", err)
	}
	foundStop := false
	for _, op := range m2.ops {
		if op.code == OpEndMovieRecInCard {
			foundStop = true
		}
	}
	if !foundStop {
		t.Fatal("defer did NOT send 0x920B EndMovieRecInCard on mid-recording error")
	}

	// 3. 0xC10B MovieRecordInterrupted must report error AND still run defer 0x920B!
	m3 := &mockMovieMediaSession{
		events: [][]byte{
			encodeEventExPacket(PTPEventEx{Code: EvtMovieRecordInterrupted, Params: []uint32{0x02}}),
		},
	}
	res3, err := RecordMovie(m3, &cmds.Builder{}, MovieRecOpts{
		Duration:     50 * time.Millisecond,
		PollInterval: 5 * time.Millisecond,
	})
	if err == nil || !res3.Interrupted || !res3.StoppedOK {
		t.Fatalf("expected 0xC10B interrupt + defer stop, got err=%v res=%+v", err, res3)
	}
}

func TestListCardMediaAndPullMediaObject(t *testing.T) {
	m := &mockMovieMediaSession{
		storages: []uint32{0x00010001},
		handlesBySid: map[uint32][]uint32{
			0x00010001: {0x10000001, 0x10000002, 0x10000003, 0x10000004},
		},
		objInfos: map[uint32]CardMediaObject{
			0x10000001: {StorageID: 0x00010001, FormatCode: ObjFmtAssociation, Filename: "100NCZ_8"},
			0x10000002: {StorageID: 0x00010001, FormatCode: ObjFmtEXIFRaw, Size: 50000000, Width: 8256, Height: 5504, Filename: "DSC_0001.NEF", CaptureDate: "20261214T100000"},
			0x10000003: {StorageID: 0x00010001, FormatCode: ObjFmtHEIF, Size: 12000000, Width: 8256, Height: 5504, Filename: "DSC_0002.HIF", CaptureDate: "20261214T100100"},
			0x10000004: {StorageID: 0x00010001, FormatCode: ObjFmtMOV, Size: 90000000, Width: 8256, Height: 5504, Filename: "DSC_0003.MOV", CaptureDate: "20261214T100200"},
		},
		objBlobs: map[uint32][]byte{
			0x10000004: []byte("FAKE_MOV_PAYLOAD"),
		},
	}

	b := &cmds.Builder{}
	objs, err := ListCardMedia(m, b, 2)
	if err != nil {
		t.Fatalf("ListCardMedia: %v", err)
	}
	// Limit=2 skips directory 0x10000001 and returns newest 2 files in chronological order.
	if len(objs) != 2 || objs[0].Filename != "DSC_0002.HIF" || objs[1].Filename != "DSC_0003.MOV" {
		t.Fatalf("ListCardMedia(limit=2) mismatch: %+v", objs)
	}
	if objs[0].FormatName != "HEIF" || objs[1].FormatName != "MOV" || objs[1].Width != 8256 {
		t.Fatalf("ObjectInfo decode mismatch: %+v", objs)
	}

	blob, err := PullMediaObject(m, b, 0x10000004)
	if err != nil || string(blob) != "FAKE_MOV_PAYLOAD" {
		t.Fatalf("PullMediaObject = (%q, %v)", string(blob), err)
	}
}
