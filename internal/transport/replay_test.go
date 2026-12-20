package transport

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
)

func replayLines(containers ...ptp.Container) []string {
	lines := make([]string, 0, len(containers))
	for _, c := range containers {
		lines = append(lines, hex.EncodeToString(c.Encode()))
	}
	return lines
}

func TestReplayUsesRecordedDataAndResponses(t *testing.T) {
	b := &cmds.Builder{}
	read := b.MemRead(0xf025, 0, 4, 0)
	data := ptp.NewData(read.Wire.Code, read.Wire.TransID, []byte{1, 2, 3, 4})
	busy := b.MemRead(0xf025, 4, 4, 0)
	busyResponse := ptp.NewResponse(ptp.RCDeviceBusy, busy.Wire.TransID,
		uint32(ptp.RCDeviceBusy), 0, 0, 0, 0)
	replay := &ReplayTransport{Log: replayLines(
		read.Wire, data, ptp.ResponseOK(read.Wire.Code, read.Wire.TransID),
		busy.Wire, busyResponse,
	)}
	sess, err := replay.Open("")
	if err != nil {
		t.Fatal(err)
	}
	res, err := sess.Exec(read)
	if err != nil || !res.OK || !bytes.Equal(res.Data, data.Payload) {
		t.Fatalf("recorded read was not replayed: %+v, %v", res, err)
	}
	if len(res.Containers) != 3 {
		t.Fatalf("containers=%d, want command/data/response", len(res.Containers))
	}
	res, err = sess.Exec(busy)
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.Code != ptp.RCDeviceBusy {
		t.Fatalf("recorded failure was hidden: %+v", res)
	}

	// Z8 dual-layer [outer=0x2001, r1=0x201d] in replay must also surface failure.
	deny := b.AddrRead(0x0040160000, 16)
	denyResp := ptp.NewResponse(ptp.RCOK, deny.Wire.TransID, uint32(ptp.RCInvalidDevicePropValue), 0, 0, 0, 0)
	replay.Log = append(replay.Log, replayLines(deny.Wire, denyResp)...)
	res, err = sess.Exec(deny)
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.Code != ptp.RCInvalidDevicePropValue {
		t.Fatalf("dual-layer r1=0x201d failure was hidden in replay: %+v", res)
	}
}

func TestReplayLoadFromFile(t *testing.T) {
	b := &cmds.Builder{}
	c := b.MemRead(0xf025, 0, 4, 0)
	path := filepath.Join(t.TempDir(), "session.hex")
	content := "# recorded session\n\n" + strings.Join(replayLines(
		c.Wire, ptp.ResponseOK(c.Wire.Code, c.Wire.TransID)), "\n") + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	replay := &ReplayTransport{}
	sess, err := replay.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := sess.Exec(c); err != nil || !res.OK {
		t.Fatalf("loaded replay failed: %+v, %v", res, err)
	}
	bad := filepath.Join(t.TempDir(), "bad.hex")
	if err := os.WriteFile(bad, []byte("0c0000000000000000000000ff\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadReplay(bad); err == nil {
		t.Fatal("malformed replay container was accepted")
	}
}

func TestReplayMismatchDoesNotConsumeInput(t *testing.T) {
	b := &cmds.Builder{}
	want := b.MemRead(0xf025, 0, 4, 0)
	other := b.MemRead(0xf029, 0, 4, 3)
	replay := &ReplayTransport{Log: replayLines(want.Wire, ptp.ResponseOK(want.Wire.Code, want.Wire.TransID))}
	sess, err := replay.Open("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sess.Exec(other); err == nil {
		t.Fatal("mismatched command unexpectedly replayed")
	}
	if replay.pos != 0 {
		t.Fatalf("mismatch consumed input: pos=%d", replay.pos)
	}
	if res, err := sess.Exec(want); err != nil || !res.OK {
		t.Fatalf("matching command after mismatch failed: %+v, %v", res, err)
	}
}
