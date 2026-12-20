// SPDX-License-Identifier: Apache-2.0
package sapp

import (
	"encoding/binary"
	"testing"
)

func TestDispCtrlBusAndMemWrite(t *testing.T) {
	sim, err := NewSimDevice("Z8")
	if err != nil {
		t.Fatalf("NewSimDevice: %v", err)
	}
	conn := sim.StartPipe()
	defer conn.Close()
	c := NewClient(conn)

	hello, err := c.Hello()
	if err != nil {
		t.Fatalf("Hello: %v", err)
	}
	if hello.CapsLo&CapDispDebug == 0 {
		t.Fatalf("expected CapDispDebug (0x1000) in CapsLo=0x%04x", hello.CapsLo)
	}

	// MEM_WRITE + MEM_READ round-trip and fault trap on unmapped address.
	mw, err := c.MemWrite(0x15486210, []uint32{0x02000301, 0x00000100})
	if err != nil {
		t.Fatalf("MemWrite: %v", err)
	}
	if mw.WordsWritten != 2 || mw.LastReadback != 0x00000100 {
		t.Fatalf("unexpected MemWrite result: %+v", mw)
	}
	rb, err := c.MemRead(0x15486210, 8)
	if err != nil {
		t.Fatalf("MemRead: %v", err)
	}
	if binary.LittleEndian.Uint32(rb[0:4]) != 0x02000301 || binary.LittleEndian.Uint32(rb[4:8]) != 0x00000100 {
		t.Fatalf("MemRead mismatch: %x", rb)
	}
	if _, err := c.MemWrite(0x0000F000, []uint32{0x12345678}); !IsProtoStatus(err, StatusFaultTrapped) {
		t.Fatalf("expected StatusFaultTrapped on unmapped MemWrite, got %v", err)
	}

	// DISP_CTRL lifecycle: init -> pattern -> backlight -> present -> off.
	dg, err := c.DispCtrl(DispActionInit, 0, 0, 0)
	if err != nil || dg.RC != uint32(StatusOK) || !dg.Ready() || dg.Width != 1024 || dg.Height != 682 {
		t.Fatalf("DispCtrl init unexpected: dg=%+v err=%v", dg, err)
	}
	dg2, err := c.DispCtrl(DispActionPattern, 6, 0, 0)
	if err != nil || dg2.RC != uint32(StatusOK) || dg2.FramesPresented <= dg.FramesPresented {
		t.Fatalf("DispCtrl pattern unexpected: dg2=%+v err=%v", dg2, err)
	}
	dg3, err := c.DispCtrl(DispActionBacklight, 0x80, 1, 0)
	if err != nil || dg3.RC != uint32(StatusOK) || !dg3.BacklightOn() {
		t.Fatalf("DispCtrl backlight unexpected: dg3=%+v err=%v", dg3, err)
	}
	dg4, err := c.DispCtrl(DispActionOff, 0, 0, 0)
	if err != nil || dg4.RC != uint32(StatusOK) || dg4.Ready() {
		t.Fatalf("DispCtrl off unexpected: dg4=%+v err=%v", dg4, err)
	}

	// DISP_BUS SPI9 + I2C0 write/read round-trip.
	spiRes, err := c.DispSPI9Send([]uint16{0x023, 0x051, 0x1FF}, true, 2)
	if err != nil || spiRes.RC != uint32(StatusOK) || spiRes.Aux0 != 3 {
		t.Fatalf("DispSPI9Send unexpected: %+v err=%v", spiRes, err)
	}
	i2cW, err := c.DispI2C0Write(0x3E, 0x00, 0x11)
	if err != nil || i2cW.RC != uint32(StatusOK) {
		t.Fatalf("DispI2C0Write unexpected: %+v err=%v", i2cW, err)
	}
	i2cR, err := c.DispI2C0Read(0x3E, 0x00, 2)
	if err != nil || i2cR.RC != uint32(StatusOK) || len(i2cR.Data) != 2 || i2cR.Data[0] != 0x11 || i2cR.Data[1] != 0x0F {
		t.Fatalf("DispI2C0Read unexpected: %+v err=%v", i2cR, err)
	}
}
