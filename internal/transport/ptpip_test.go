// Package transport — Live TCP PTP/IP loopback regression tests against a
// simulated Z8 v3.12 camera server (0x1001, 0xF001/0xF002 gate, 0xF032/0xF033
// DRAM hot-read/write, 0x201d denylist rejection, and client fail-safe block).
package transport

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
)

func startMockZ8PTPIPServer(t *testing.T, sim *SimTransport) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	sess, err := sim.Open("")
	if err != nil {
		_ = ln.Close()
		t.Fatalf("sim open: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		// Accept Command TCP channel
		cmdConn, err := ln.Accept()
		if err != nil {
			return
		}
		defer cmdConn.Close()

		pType, _, err := readPTPIPPacket(cmdConn)
		if err != nil || pType != ptpipInitCommandReq {
			return
		}
		// Send Init_Command_Ack (connNum = 0x42 + 16B camera GUID + UTF-16LE name + ver)
		ack := make([]byte, 4+16+len(encodeUTF16LEZ("Nikon Z 8"))+4)
		binary.LittleEndian.PutUint32(ack[0:4], 0x42)
		_ = writePTPIPPacket(cmdConn, ptpipInitCommandAck, ack)

		// Accept Event TCP channel
		evtConn, err := ln.Accept()
		if err != nil {
			return
		}
		defer evtConn.Close()
		eType, _, err := readPTPIPPacket(evtConn)
		if err != nil || eType != ptpipInitEventReq {
			return
		}
		_ = writePTPIPPacket(evtConn, ptpipInitEventAck, nil)

		// Serve Operation_Request loop
		for {
			opType, body, err := readPTPIPPacket(cmdConn)
			if err != nil || opType != ptpipOperationReq || len(body) < 10 {
				return
			}
			phase := binary.LittleEndian.Uint32(body[0:4])
			code := binary.LittleEndian.Uint16(body[4:6])
			tid := binary.LittleEndian.Uint32(body[6:10])
			var params []uint32
			for off := 10; off+4 <= len(body); off += 4 {
				params = append(params, binary.LittleEndian.Uint32(body[off:off+4]))
			}
			var outPayload []byte
			if phase == ptpipDataPhaseOut {
				for {
					dt, db, err := readPTPIPPacket(cmdConn)
					if err != nil {
						return
					}
					if dt == ptpipDataPacket && len(db) >= 4 {
						outPayload = append(outPayload, db[4:]...)
					} else if dt == ptpipEndDataPacket {
						if len(db) >= 4 {
							outPayload = append(outPayload, db[4:]...)
						}
						break
					}
				}
			}

			if code == ptp.OCOpenSession {
				resp := make([]byte, 6)
				binary.LittleEndian.PutUint16(resp[0:2], ptp.RCOK)
				binary.LittleEndian.PutUint32(resp[2:6], tid)
				_ = writePTPIPPacket(cmdConn, ptpipOperationResp, resp)
				continue
			}

			cmd := cmds.Command{
				Wire: ptp.NewCommand(code, tid, params...),
				Data: outPayload,
			}
			res, err := sess.Exec(cmd)
			if err != nil {
				return
			}
			if len(res.Data) > 0 && len(outPayload) == 0 {
				var sb [12]byte
				binary.LittleEndian.PutUint32(sb[0:4], tid)
				binary.LittleEndian.PutUint64(sb[4:12], uint64(len(res.Data)))
				_ = writePTPIPPacket(cmdConn, ptpipStartDataPacket, sb[:])
				endPkt := make([]byte, 4+len(res.Data))
				binary.LittleEndian.PutUint32(endPkt[0:4], tid)
				copy(endPkt[4:], res.Data)
				_ = writePTPIPPacket(cmdConn, ptpipEndDataPacket, endPkt)
			}

			// Extract wire outer code from response container
			wireCode := res.Code
			if len(res.Containers) > 0 {
				last := res.Containers[len(res.Containers)-1]
				if last.Type == ptp.TypeResponse {
					wireCode = last.Code
				}
			}
			resp := make([]byte, 6+len(res.Params)*4)
			binary.LittleEndian.PutUint16(resp[0:2], wireCode)
			binary.LittleEndian.PutUint32(resp[2:6], tid)
			for i, rp := range res.Params {
				binary.LittleEndian.PutUint32(resp[6+i*4:10+i*4], rp)
			}
			_ = writePTPIPPacket(cmdConn, ptpipOperationResp, resp)
			if code == ptp.OCCloseSession {
				return
			}
		}
	}()

	cleanup := func() {
		_ = ln.Close()
		_ = sess.Close()
		select {
		case <-done:
		case <-time.After(1 * time.Second):
		}
	}
	return ln.Addr().String(), cleanup
}

func TestPTPIPTransportZ8HotControlLoopback(t *testing.T) {
	sim := NewSim()
	addr, stop := startMockZ8PTPIPServer(t, sim)
	defer stop()

	tp := NewPTPIP(addr)
	sess, err := tp.Open("")
	if err != nil {
		t.Fatalf("PTPIP Open(%s) failed: %v", addr, err)
	}
	defer sess.Close()

	b := &cmds.Builder{}

	// 1. Standard 0x1001 GetDeviceInfo over live TCP PTP/IP
	infoRes, err := sess.Exec(b.Raw(ptp.OCGetDeviceInfo, nil, nil))
	if err != nil || !infoRes.OK || !bytes.Contains(infoRes.Data, []byte("Model=Z 8")) {
		t.Fatalf("GetDeviceInfo failed: err=%v res=%+v", err, infoRes)
	}

	// 2. Without 0xF001 maintenance open, 0xF032 MUST return outer 0xA004
	unauthRes, err := sess.Exec(b.AddrRead(0x0a02808000, 16))
	if err != nil || unauthRes.OK || unauthRes.Code != ptp.RCNikonInvalidStatus {
		t.Fatalf("expected 0xA004 without maint, got err=%v res=%+v", err, unauthRes)
	}

	// 3. Client-side MMU unmapped hole guardrail MUST block locally before touching TCP
	holeCmd := b.AddrRead(0x0048000000, 16)
	holeRes, err := sess.Exec(holeCmd)
	if err != nil || holeRes.OK || holeCmd.Blocked() == "" {
		t.Fatalf("expected client fail-safe block on MMU hole 0x48000000, got %+v", holeRes)
	}

	// 4. Full 0xF001 -> 0xF032 read -> 0xF033 DRAM hot-write -> readback -> 0x201D denylist -> 0xF002
	err = ExecWithMaint(sess, b, true, func() error {
		r0, err := sess.Exec(b.AddrRead(0x0a02808000, 8))
		if err != nil || !r0.OK || len(r0.Data) != 8 {
			t.Fatalf("0xF032 read failed: err=%v res=%+v", err, r0)
		}
		patch := []byte("Z8DGOMAC")
		wRes, err := sess.Exec(b.AddrWrite(0x0a02808000, patch))
		if err != nil || !wRes.OK {
			t.Fatalf("0xF033 write failed: err=%v res=%+v", err, wRes)
		}
		r1, err := sess.Exec(b.AddrRead(0x0a02808000, 8))
		if err != nil || !r1.OK || !bytes.Equal(r1.Data, patch) {
			t.Fatalf("0xF032 readback mismatch: got=%x want=%x", r1.Data, patch)
		}

		// Camera-side Rule 5 dynamic RID 0x08 denylist @ 0x0a04800000 -> r1=0x201d
		denyRes, err := sess.Exec(b.AddrRead(0x0a04800000, 16))
		if err != nil || denyRes.OK || denyRes.Code != ptp.RCInvalidDevicePropValue {
			t.Fatalf("expected r1=0x201d on RID08VA, got err=%v res=%+v", err, denyRes)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ExecWithMaint failed: %v", err)
	}
}
