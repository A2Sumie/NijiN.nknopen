//go:build windows

// WPD/MTP transport for Windows.
//
// The device link is the standard Windows Portable Devices MTP vendor-extension
// channel: IPortableDevice::SendCommand with WPD_COMMAND_MTP_EXT_* command keys,
// the vendor opcode in WPD_PROPERTY_MTP_EXT_OPERATION_CODE and the parameter
// words in WPD_PROPERTY_MTP_EXT_OPERATION_PARAMS.
package transport

import (
	"encoding/binary"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"nknopen/internal/cmds"
	"nknopen/internal/propkey"
	"nknopen/internal/ptp"
)

var (
	ole32             = syscall.NewLazyDLL("ole32.dll")
	cfgmgr32          = syscall.NewLazyDLL("cfgmgr32.dll")
	procCoInit        = ole32.NewProc("CoInitializeEx")
	procCoUninit      = ole32.NewProc("CoUninitialize")
	procCoCreate      = ole32.NewProc("CoCreateInstance")
	procCoTaskMemFree = ole32.NewProc("CoTaskMemFree")
	procCMListSize    = cfgmgr32.NewProc("CM_Get_Device_Interface_List_SizeW")
	procCMList        = cfgmgr32.NewProc("CM_Get_Device_Interface_ListW")
)

const (
	coinitApartmentThreaded = 0x2
	clsctxInprocServer      = 0x1
)

type guid struct {
	d1 uint32
	d2 uint16
	d3 uint16
	d4 [8]byte
}

// GUIDs (public SDK constants; see internal/propkey for the byte-level match).
var (
	guidDevInterfaceWPD  = guid{0x6AC27878, 0xA6FA, 0x4155, [8]byte{0xBA, 0x85, 0xF9, 0x8F, 0x49, 0x1D, 0x4F, 0x33}}
	clsidPortableDevice  = guid{0x728A21C5, 0x3D9E, 0x48D7, [8]byte{0x98, 0x10, 0x86, 0x48, 0x48, 0xF0, 0xF4, 0x04}}
	clsidPortableValues  = guid{0x0C15D503, 0xD017, 0x47CE, [8]byte{0x90, 0x16, 0x7B, 0x3F, 0x97, 0x87, 0x21, 0xCC}}
	clsidPropVariantColl = guid{0x08A99E2F, 0x6D6D, 0x4B80, [8]byte{0xAF, 0x5A, 0xBA, 0xF2, 0xBC, 0xBE, 0x4C, 0xB9}}
	iidPortableDevice    = guid{0x625E2DF8, 0x6392, 0x4CF0, [8]byte{0x9A, 0xD1, 0x3C, 0xFA, 0x5F, 0x17, 0x77, 0x5C}}
	iidPortableValues    = guid{0x6848F6F2, 0x3155, 0x4F86, [8]byte{0xB6, 0xF5, 0x26, 0x3E, 0xEE, 0xAB, 0x31, 0x43}}
	iidPropVariantColl   = guid{0x89B2E422, 0x4F1B, 0x4316, [8]byte{0xBC, 0xEF, 0xA4, 0x4A, 0xFE, 0xA8, 0x3E, 0xB3}}
)

type pkey struct {
	fmtid guid
	pid   uint32
}

// Property keys used on the wire (public SDK).
var (
	commonFmt         = guid{0xF0422A9C, 0x5DC8, 0x4440, [8]byte{0xB5, 0xBD, 0x5D, 0xF2, 0x88, 0x35, 0x65, 0x8A}}
	keyCommonCategory = pkey{commonFmt, 1001}
	keyCommonID       = pkey{commonFmt, 1002}
	keyCommonHResult  = pkey{commonFmt, 1003}
	mtpExtFmt         = guid{0x4D545058, 0x1A2E, 0x4106, [8]byte{0xA3, 0x57, 0x77, 0x1E, 0x08, 0x19, 0xFC, 0x56}}
	keyOpCode         = pkey{mtpExtFmt, 1001}
	keyOpParams       = pkey{mtpExtFmt, 1002}
	keyRespCode       = pkey{mtpExtFmt, 1003}
	keyRespParams     = pkey{mtpExtFmt, 1004}
	keyXferContext    = pkey{mtpExtFmt, 1006}
	keyTotalSize      = pkey{mtpExtFmt, 1007}
	keyBytesToRead    = pkey{mtpExtFmt, 1008}
	keyBytesToWrite   = pkey{mtpExtFmt, 1010}
	keyXferData       = pkey{mtpExtFmt, 1012}

	devPropsFmt          = guid{0x26D4979A, 0xE643, 0x4626, [8]byte{0x9E, 0x2B, 0x73, 0x6D, 0xC0, 0xC9, 0x2F, 0xDC}}
	keyDevFirmwareVer    = pkey{devPropsFmt, 3}
	keyDevPowerLevel     = pkey{devPropsFmt, 4}
	keyDevManufacturer   = pkey{devPropsFmt, 7}
	keyDevModel          = pkey{devPropsFmt, 8}
	keyDevSerialNumber   = pkey{devPropsFmt, 9}
	keyDevFriendlyName   = pkey{devPropsFmt, 12}
)

func comCall(obj unsafe.Pointer, slot uintptr, args ...uintptr) (uintptr, error) {
	if obj == nil {
		return 0, fmt.Errorf("wpd: null COM object")
	}
	vtable := *(*unsafe.Pointer)(obj)
	fn := *(*uintptr)(unsafe.Add(vtable, comVtableOffset(slot)))
	all := append([]uintptr{uintptr(obj)}, args...)
	r, _, _ := syscall.SyscallN(fn, all...)
	runtime.KeepAlive(obj)
	if int32(r) < 0 {
		return r, fmt.Errorf("wpd: COM call slot 0x%x failed hr=0x%08x", slot, uint32(r))
	}
	return r, nil
}

func comRelease(obj unsafe.Pointer) {
	if obj != nil {
		vtable := *(*unsafe.Pointer)(obj)
		fn := *(*uintptr)(unsafe.Add(vtable, comVtableOffset(0x08)))
		syscall.SyscallN(fn, uintptr(obj))
		runtime.KeepAlive(obj)
	}
}

type values struct{ p unsafe.Pointer }

func newValues() (*values, error) {
	var p unsafe.Pointer
	hr, _, _ := procCoCreate.Call(uintptr(unsafe.Pointer(&clsidPortableValues)), 0,
		clsctxInprocServer, uintptr(unsafe.Pointer(&iidPortableValues)), uintptr(unsafe.Pointer(&p)))
	runtime.KeepAlive(&p)
	if int32(hr) < 0 || p == nil {
		return nil, fmt.Errorf("wpd: CoCreateInstance(PortableDeviceValues) hr=0x%08x", uint32(hr))
	}
	return &values{p: p}, nil
}

func (v *values) release() { comRelease(v.p); v.p = nil }

func (v *values) setU32(k pkey, val uint32) error {
	_, err := comCall(v.p, slotSetU32, uintptr(unsafe.Pointer(&k)), uintptr(val))
	runtime.KeepAlive(&k)
	return err
}

func (v *values) setU64(k pkey, val uint64) error {
	args := []uintptr{uintptr(unsafe.Pointer(&k)), uintptr(val)}
	if unsafe.Sizeof(uintptr(0)) == 4 {
		args = append(args, uintptr(val>>32)) // stdcall ULONGLONG uses two words on x86
	}
	_, err := comCall(v.p, slotSetU64, args...)
	runtime.KeepAlive(&k)
	return err
}

func (v *values) setGuid(k pkey, g guid) error {
	_, err := comCall(v.p, slotSetGuid, uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&g)))
	runtime.KeepAlive(&k)
	runtime.KeepAlive(&g)
	return err
}

func (v *values) setString(k pkey, s string) error {
	w, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		return err
	}
	_, err = comCall(v.p, slotSetString, uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(w)))
	runtime.KeepAlive(&k)
	runtime.KeepAlive(w)
	return err
}

func (v *values) setBuffer(k pkey, b []byte) error {
	var ptr uintptr
	if len(b) > 0 {
		ptr = uintptr(unsafe.Pointer(&b[0]))
	}
	_, err := comCall(v.p, slotSetBuffer, uintptr(unsafe.Pointer(&k)), ptr, uintptr(len(b)))
	runtime.KeepAlive(&k)
	runtime.KeepAlive(b)
	return err
}

func (v *values) setU32Collection(k pkey, vals []uint32) error {
	var coll unsafe.Pointer
	hr, _, _ := procCoCreate.Call(uintptr(unsafe.Pointer(&clsidPropVariantColl)), 0,
		clsctxInprocServer, uintptr(unsafe.Pointer(&iidPropVariantColl)), uintptr(unsafe.Pointer(&coll)))
	runtime.KeepAlive(&coll)
	if int32(hr) < 0 || coll == nil {
		return fmt.Errorf("wpd: CoCreateInstance(PropVariantCollection) hr=0x%08x", uint32(hr))
	}
	defer comRelease(coll)
	for _, x := range vals {
		pv := make([]byte, propVariantSize())
		binary.LittleEndian.PutUint16(pv[0:], 0x13) // VT_UI4
		binary.LittleEndian.PutUint32(pv[8:], x)
		_, err := comCall(coll, slotPVAdd, uintptr(unsafe.Pointer(&pv[0])))
		runtime.KeepAlive(pv)
		if err != nil {
			return err
		}
	}
	_, err := comCall(v.p, slotSetPVColl, uintptr(unsafe.Pointer(&k)), uintptr(coll))
	runtime.KeepAlive(&k)
	runtime.KeepAlive(coll)
	return err
}

func (v *values) getU32(k pkey) (uint32, error) {
	var out uint32
	_, err := comCall(v.p, slotGetU32, uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&out)))
	runtime.KeepAlive(&k)
	runtime.KeepAlive(&out)
	if err != nil {
		return 0, err
	}
	return out, nil
}

func (v *values) getError(k pkey) (int32, error) {
	var out int32
	_, err := comCall(v.p, slotGetError, uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&out)))
	runtime.KeepAlive(&k)
	runtime.KeepAlive(&out)
	if err != nil {
		return 0, err
	}
	return out, nil
}

func (v *values) getU64(k pkey) (uint64, error) {
	var out uint64
	_, err := comCall(v.p, slotGetU64, uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&out)))
	runtime.KeepAlive(&k)
	runtime.KeepAlive(&out)
	if err != nil {
		return 0, err
	}
	return out, nil
}

func (v *values) getBuffer(k pkey) ([]byte, error) {
	var ptr unsafe.Pointer
	var n uint32
	_, err := comCall(v.p, slotGetBuffer, uintptr(unsafe.Pointer(&k)),
		uintptr(unsafe.Pointer(&ptr)), uintptr(unsafe.Pointer(&n)))
	runtime.KeepAlive(&k)
	runtime.KeepAlive(&ptr)
	runtime.KeepAlive(&n)
	if err != nil {
		return nil, err
	}
	if ptr == nil || n == 0 {
		return nil, nil
	}
	defer procCoTaskMemFree.Call(uintptr(ptr))
	src := unsafe.Slice((*byte)(ptr), n)
	out := make([]byte, n)
	copy(out, src)
	return out, nil
}

func (v *values) getString(k pkey) (string, error) {
	var ptr unsafe.Pointer
	_, err := comCall(v.p, slotGetString, uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&ptr)))
	runtime.KeepAlive(&k)
	runtime.KeepAlive(&ptr)
	if err != nil {
		return "", err
	}
	if ptr == nil {
		return "", nil
	}
	defer procCoTaskMemFree.Call(uintptr(ptr))
	return utf16PtrToString(ptr), nil
}

func (v *values) getU32Collection(k pkey) ([]uint32, error) {
	var coll unsafe.Pointer
	_, err := comCall(v.p, slotGetPVColl, uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&coll)))
	runtime.KeepAlive(&k)
	runtime.KeepAlive(&coll)
	if err != nil || coll == nil {
		return nil, err
	}
	defer comRelease(coll)
	var count uint32
	_, err = comCall(coll, slotPVGetCount, uintptr(unsafe.Pointer(&count)))
	runtime.KeepAlive(&count)
	if err != nil {
		return nil, err
	}
	out := make([]uint32, 0, count)
	for i := uint32(0); i < count; i++ {
		pv := make([]byte, propVariantSize())
		_, err := comCall(coll, slotPVGetAt, uintptr(i), uintptr(unsafe.Pointer(&pv[0])))
		runtime.KeepAlive(pv)
		if err != nil {
			return nil, err
		}
		vt := binary.LittleEndian.Uint16(pv[0:])
		if vt == 0x13 || vt == 0x15 || vt == 0x03 { // VT_UI4 / VT_UI8 / VT_I4
			out = append(out, binary.LittleEndian.Uint32(pv[8:]))
		}
	}
	return out, nil
}

func utf16PtrToString(p unsafe.Pointer) string {
	if p == nil {
		return ""
	}
	var out []uint16
	for i := 0; ; i++ {
		c := *(*uint16)(unsafe.Add(p, i*2))
		if c == 0 {
			break
		}
		out = append(out, c)
	}
	return string(utf16Decode(out))
}

func utf16Decode(s []uint16) []byte {
	var out []rune
	for _, r := range s {
		out = append(out, rune(r))
	}
	return []byte(string(out))
}

// ---------------- transport ----------------

type wpdTransport struct{}

// platformTransport returns the WPD transport on Windows.
func platformTransport() Transport { return &wpdTransport{} }

func extraPlatformTransports() map[string]Transport { return nil }

func (w *wpdTransport) Name() string { return "wpd" }

func (w *wpdTransport) Enumerate() ([]Device, error) {
	var size uint32
	g := guidDevInterfaceWPD
	r, _, _ := procCMListSize.Call(uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&g)), 0, 0)
	runtime.KeepAlive(&size)
	runtime.KeepAlive(&g)
	if r != 0 || size <= 1 {
		return nil, nil
	}
	buf := make([]uint16, size+4)
	r, _, _ = procCMList.Call(uintptr(unsafe.Pointer(&g)), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(size))
	runtime.KeepAlive(&g)
	runtime.KeepAlive(buf)
	if r != 0 {
		return nil, fmt.Errorf("wpd: CM_Get_Device_Interface_ListW rc=%d", r)
	}
	var out []Device
	var cur []uint16
	for _, c := range buf {
		if c == 0 {
			if len(cur) > 0 {
				id := string(utf16Decode(cur))
				out = append(out, Device{ID: id, Name: friendlyName(id)})
				cur = nil
			}
			continue
		}
		cur = append(cur, c)
	}
	return out, nil
}

type wpdSession struct {
	dev    unsafe.Pointer
	orig   string
	locked bool
}

func (w *wpdTransport) Open(id string) (Session, error) {
	if id == "" {
		devs, err := w.Enumerate()
		if err != nil {
			return nil, err
		}
		id = selectDefaultDeviceID(devs)
		if id == "" {
			return nil, fmt.Errorf("wpd: no device found")
		}
	}

	// STA COM objects must be used and released on the thread that created them.
	runtime.LockOSThread()
	hr, _, _ := procCoInit.Call(0, coinitApartmentThreaded)
	if int32(hr) < 0 {
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("wpd: CoInitializeEx hr=0x%08x", uint32(hr))
	}
	fail := func(err error) (Session, error) {
		procCoUninit.Call()
		runtime.UnlockOSThread()
		return nil, err
	}

	var dev unsafe.Pointer
	hr, _, _ = procCoCreate.Call(uintptr(unsafe.Pointer(&clsidPortableDevice)), 0,
		clsctxInprocServer, uintptr(unsafe.Pointer(&iidPortableDevice)), uintptr(unsafe.Pointer(&dev)))
	runtime.KeepAlive(&dev)
	if int32(hr) < 0 || dev == nil {
		return fail(fmt.Errorf("wpd: CoCreateInstance(PortableDevice) hr=0x%08x", uint32(hr)))
	}
	info, err := newValues()
	if err != nil {
		comRelease(dev)
		return fail(err)
	}
	_ = info.setString(pkey{guid{0x204D9F0C, 0x2292, 0x4080, [8]byte{0x9F, 0x42, 0x40, 0x66, 0x4E, 0x70, 0xF8, 0x59}}, 2}, "nknopen")
	_ = info.setU32(pkey{guid{0x204D9F0C, 0x2292, 0x4080, [8]byte{0x9F, 0x42, 0x40, 0x66, 0x4E, 0x70, 0xF8, 0x59}}, 3}, 1)
	wid, err := syscall.UTF16PtrFromString(id)
	if err != nil {
		info.release()
		comRelease(dev)
		return fail(err)
	}
	_, err = comCall(dev, slotOpen, uintptr(unsafe.Pointer(wid)), uintptr(info.p))
	runtime.KeepAlive(wid)
	runtime.KeepAlive(info)
	if err != nil {
		info.release()
		comRelease(dev)
		return fail(err)
	}
	info.release()
	return &wpdSession{dev: dev, orig: id, locked: true}, nil
}

func (s *wpdSession) Close() error {
	if !s.locked {
		return nil
	}
	var err error
	if s.dev != nil {
		_, err = comCall(s.dev, slotClose)
		comRelease(s.dev)
		s.dev = nil
	}
	procCoUninit.Call()
	s.locked = false
	runtime.UnlockOSThread()
	return err
}

// ReadDeviceSummary queries WPD "DEVICE" object properties (Model, SerialNumber,
// FirmwareVersion, Manufacturer, FriendlyName, PowerLevel) without raw MTP traffic.
func (s *wpdSession) ReadDeviceSummary() (DeviceSummary, error) {
	if s.dev == nil {
		return DeviceSummary{}, fmt.Errorf("wpd: session is closed")
	}
	var content unsafe.Pointer
	_, err := comCall(s.dev, slotContent, uintptr(unsafe.Pointer(&content)))
	runtime.KeepAlive(&content)
	if err != nil || content == nil {
		return DeviceSummary{}, fmt.Errorf("wpd: Content failed: %w", err)
	}
	defer comRelease(content)

	var props unsafe.Pointer
	_, err = comCall(content, slotContentProperties, uintptr(unsafe.Pointer(&props)))
	runtime.KeepAlive(&props)
	if err != nil || props == nil {
		return DeviceSummary{}, fmt.Errorf("wpd: Properties failed: %w", err)
	}
	defer comRelease(props)

	objID, err := syscall.UTF16PtrFromString("DEVICE")
	if err != nil {
		return DeviceSummary{}, err
	}
	var rawVals unsafe.Pointer
	_, err = comCall(props, slotPropertiesGetValue, uintptr(unsafe.Pointer(objID)), 0, uintptr(unsafe.Pointer(&rawVals)))
	runtime.KeepAlive(objID)
	runtime.KeepAlive(&rawVals)
	if err != nil || rawVals == nil {
		return DeviceSummary{}, fmt.Errorf("wpd: GetValues(DEVICE) failed: %w", err)
	}
	vals := &values{p: rawVals}
	defer vals.release()

	var sum DeviceSummary
	sum.Manufacturer, _ = vals.getString(keyDevManufacturer)
	sum.Model, _ = vals.getString(keyDevModel)
	sum.SerialNumber, _ = vals.getString(keyDevSerialNumber)
	sum.FirmwareVersion, _ = vals.getString(keyDevFirmwareVer)
	sum.FriendlyName, _ = vals.getString(keyDevFriendlyName)
	if lvl, err := vals.getU32(keyDevPowerLevel); err == nil {
		sum.BatteryLevel = int(lvl)
	}
	return sum, nil
}

func (s *wpdSession) endTransferBestEffort(ctx string) (uint16, []uint32) {
	if ctx == "" || s.dev == nil {
		return 0, nil
	}
	params, err := newValues()
	if err != nil {
		return 0, nil
	}
	defer params.release()
	_ = params.setGuid(keyCommonCategory, mtpExtFmt)
	_ = params.setU32(keyCommonID, uint32(propkey.CmdEndTransfer))
	_ = params.setString(keyXferContext, ctx)
	var out unsafe.Pointer
	_, err = comCall(s.dev, slotSendCommand, 0, uintptr(params.p), uintptr(unsafe.Pointer(&out)))
	runtime.KeepAlive(params)
	runtime.KeepAlive(&out)
	if err != nil || out == nil {
		return 0, nil
	}
	results := &values{p: out}
	defer results.release()
	var code uint16
	if rc, err := results.getU32(keyRespCode); err == nil {
		code = uint16(rc)
	}
	rp, _ := results.getU32Collection(keyRespParams)
	return code, rp
}

// Exec drives one command through the decoded MTP extension envelope.
func (s *wpdSession) Exec(cmd cmds.Command) (Result, error) {
	if r, blocked := Refused(cmd); blocked {
		return r, nil
	}
	res := Result{Containers: []ptp.Container{cmd.Wire}}
	transferCtx := ""
	var totalReadSize uint64
	for _, call := range cmd.Msg.Calls {
		// If Step 13 (EXECUTE_COMMAND_WITH_DATA_TO_READ) reported 0 bytes to read,
		// skip Step 15 (READ_DATA) and go straight to END_DATA_TRANSFER so we
		// collect the camera's response container (e.g. Z8 0xF032 r1=0x201d).
		if call.Cmd == propkey.CmdReadData && totalReadSize == 0 {
			continue
		}
		params, err := newValues()
		if err != nil {
			res.Err = err.Error()
			return res, err
		}
		if err := params.setGuid(keyCommonCategory, mtpExtFmt); err != nil {
			params.release()
			res.Err = err.Error()
			return res, err
		}
		if err := params.setU32(keyCommonID, uint32(call.Cmd)); err != nil {
			params.release()
			res.Err = err.Error()
			return res, err
		}
		for _, p := range call.Props {
			if err := applyProp(params, p, transferCtx, totalReadSize); err != nil {
				params.release()
				if transferCtx != "" {
					_, _ = s.endTransferBestEffort(transferCtx)
				}
				res.Err = err.Error()
				return res, err
			}
		}
		var out unsafe.Pointer
		_, err = comCall(s.dev, slotSendCommand, 0, uintptr(params.p), uintptr(unsafe.Pointer(&out)))
		runtime.KeepAlive(params)
		runtime.KeepAlive(&out)
		params.release()
		if err != nil {
			res.Err = err.Error()
			return res, err
		}
		if out != nil {
			results := &values{p: out}
			if cmdHR, err := results.getError(keyCommonHResult); err == nil && cmdHR < 0 {
				results.release()
				if transferCtx != "" && call.Cmd != propkey.CmdEndTransfer {
					_, _ = s.endTransferBestEffort(transferCtx)
				}
				err := fmt.Errorf("wpd: %s driver hr=0x%08x", call.Cmd, uint32(cmdHR))
				res.Err = err.Error()
				return res, err
			}
			if rc, err := results.getU32(keyRespCode); err == nil && rc != 0 {
				res.Code = uint16(rc)
			}
			if rp, err := results.getU32Collection(keyRespParams); err == nil && len(rp) > 0 {
				res.Params = rp
			}
			if ctx, err := results.getString(keyXferContext); err == nil && ctx != "" {
				transferCtx = ctx
			}
			if size, err := results.getU64(keyTotalSize); err == nil {
				totalReadSize = size
			} else if size, err := results.getU32(keyTotalSize); err == nil {
				totalReadSize = uint64(size)
			}
			if data, err := results.getBuffer(keyXferData); err == nil && len(data) > 0 {
				res.Data = append(res.Data, data...)
			}
			results.release()
			// Abort multi-step transfer immediately if Step 13/14 already returned a PTP error.
			if (call.Cmd == propkey.CmdDataToRead || call.Cmd == propkey.CmdDataToWrite) &&
				res.Code != 0 && res.Code != ptp.RCOK {
				if transferCtx != "" {
					_, _ = s.endTransferBestEffort(transferCtx)
				}
				break
			}
		}
	}
	if len(res.Data) > 0 {
		res.Containers = append(res.Containers, ptp.NewData(cmd.Wire.Code, cmd.Wire.TransID, res.Data))
	}
	if res.Code == 0 {
		res.OK = false
		res.Err = "wpd: missing PTP response code from driver"
		return res, nil
	}
	res.Containers = append(res.Containers, ptp.NewResponse(res.Code, cmd.Wire.TransID, res.Params...))
	eff, ok := ptp.CheckResponse(cmd.Wire.Code, res.Code, res.Params, cmds.IsMaintOpen(cmd))
	res.OK = ok
	if !ok {
		res.Code = eff
	}
	return res, nil
}

func applyProp(v *values, p propkey.Prop, transferCtx string, totalReadSize uint64) error {
	var k pkey
	k.fmtid = guidFromArray(p.Set)
	k.pid = p.PID
	switch p.PID {
	case propkey.PIDOperationCode:
		return v.setU32(k, p.U32)
	case propkey.PIDOperationParams:
		// Always set an IPortableDevicePropVariantCollection even when 0 parameters
		// are carried (e.g. 0x1001 GetDeviceInfo), otherwise WPD returns 0x80070490.
		vals := bytesToU32s(p.Buf)
		return v.setU32Collection(k, vals)
	case propkey.PIDTotalDataSize:
		return v.setU64(k, p.U64)
	case propkey.PIDTransferContext:
		if p.Kind == propkey.ValStr && p.Str != "" && p.Str != "<transfer-context>" {
			return v.setString(k, p.Str)
		}
		if transferCtx != "" {
			return v.setString(k, transferCtx)
		}
		return nil
	case propkey.PIDNumBytesToRead:
		size, err := effectiveReadSize(p.U32, totalReadSize)
		if err != nil {
			return err
		}
		if err := v.setU32(k, size); err != nil {
			return err
		}
		// WPD READ_DATA requires a destination buffer as well as its length.
		return v.setBuffer(keyXferData, make([]byte, size))
	case propkey.PIDNumBytesToWrite:
		return v.setU32(k, p.U32)
	case propkey.PIDTransferData:
		return v.setBuffer(k, p.Buf)
	default:
		switch p.Kind {
		case propkey.ValU32:
			return v.setU32(k, p.U32)
		case propkey.ValU64:
			return v.setU64(k, p.U64)
		case propkey.ValStr:
			return v.setString(k, p.Str)
		case propkey.ValBuf:
			return v.setBuffer(k, p.Buf)
		case propkey.ValGuid:
			if p.GUIDVal.Known {
				return v.setGuid(k, guidFromArray(p.GUIDVal.Value))
			}
			return v.setGuid(k, mtpExtFmt)
		}
		return nil
	}
}

func guidFromArray(g propkey.GUID) guid {
	var out guid
	out.d1 = binary.LittleEndian.Uint32(g[0:])
	out.d2 = binary.LittleEndian.Uint16(g[4:])
	out.d3 = binary.LittleEndian.Uint16(g[6:])
	copy(out.d4[:], g[8:])
	return out
}

func bytesToU32s(b []byte) []uint32 {
	out := make([]uint32, 0, len(b)/4)
	for i := 0; i+4 <= len(b); i += 4 {
		out = append(out, binary.LittleEndian.Uint32(b[i:]))
	}
	return out
}
