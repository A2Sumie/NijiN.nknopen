//go:build windows

// Package cardprep enumerates removable and external physical storage devices
// on Windows via PowerShell Storage/CIM queries with a pure Win32 kernel32.dll
// fallback (zero external dependencies).
package cardprep

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	procGetLogicalDriveStringsW = kernel32Card.NewProc("GetLogicalDriveStringsW")
	procGetDriveTypeW           = kernel32Card.NewProc("GetDriveTypeW")
	procGetVolumeInformationW   = kernel32Card.NewProc("GetVolumeInformationW")
	procGetDiskFreeSpaceExW     = kernel32Card.NewProc("GetDiskFreeSpaceExW")
)

const (
	winDriveRemovable = 2
	winDriveFixed     = 3

	ioctlStorageGetDeviceNumber = 0x002D1080
	ioctlStorageQueryProperty   = 0x002D1400
)

type winFlexStrings []string

func (f *winFlexStrings) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*f = nil
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		if s != "" {
			*f = []string{s}
		}
		return nil
	}
	var arr []string
	if err := json.Unmarshal(trimmed, &arr); err != nil {
		return err
	}
	*f = arr
	return nil
}

type psDiskRecord struct {
	Number     int            `json:"Number"`
	Name       string         `json:"Name"`
	Size       int64          `json:"Size"`
	SectorSize int            `json:"SectorSize"`
	Bus        string         `json:"Bus"`
	Table      string         `json:"Table"`
	Mounts     winFlexStrings `json:"Mounts"`
	Labels     winFlexStrings `json:"Labels"`
}

// ListRemovableDisks enumerates removable and external physical disks on
// Windows, excluding system and boot drives.
func ListRemovableDisks() ([]RemovableDisk, error) {
	if disks, err := listRemovableDisksPowerShell(); err == nil {
		return disks, nil
	}
	return listRemovableDisksWin32()
}

func listRemovableDisksPowerShell() ([]RemovableDisk, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	const psScript = `$ErrorActionPreference='SilentlyContinue';` +
		`$res=@();` +
		`$disks=Get-Disk | Where-Object { -not $_.IsBoot -and -not $_.IsSystem };` +
		`foreach($d in $disks){` +
		`$bus=[string]$d.BusType;` +
		`$wmi=Get-CimInstance Win32_DiskDrive -Filter ("Index="+$d.Number) | Select-Object -First 1;` +
		`$media=if($wmi){[string]$wmi.MediaType}else{''};` +
		`$iface=if($wmi){[string]$wmi.InterfaceType}else{''};` +
		`$isRem=($bus -in @('USB','SD','MMC','1394','Thunderbolt')) -or ($media -match 'Removable|External') -or ($iface -eq 'USB');` +
		`if(-not $isRem){continue};` +
		`$mounts=@();$labels=@();` +
		`foreach($p in (Get-Partition -DiskNumber $d.Number)){` +
		`if($p.DriveLetter){` +
		`$mounts+=($p.DriveLetter+':\');` +
		`$v=Get-Volume -DriveLetter $p.DriveLetter;` +
		`if($v -and $v.FileSystemLabel){$labels+=[string]$v.FileSystemLabel}` +
		`}};` +
		`$res+=[PSCustomObject]@{Number=[int]$d.Number;Name=[string]$d.FriendlyName;Size=[int64]$d.Size;SectorSize=[int]$d.LogicalSectorSize;Bus=if($bus){$bus}else{$iface};Table=[string]$d.PartitionStyle;Mounts=$mounts;Labels=$labels}` +
		`};` +
		`if($res.Count -eq 0){'[]'}else{ConvertTo-Json -InputObject @($res) -Depth 4 -Compress}`

	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", psScript)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) == 0 {
		return nil, nil
	}

	var recs []psDiskRecord
	if trimmed[0] == '{' {
		var one psDiskRecord
		if err := json.Unmarshal(trimmed, &one); err != nil {
			return nil, err
		}
		recs = []psDiskRecord{one}
	} else {
		if err := json.Unmarshal(trimmed, &recs); err != nil {
			return nil, err
		}
	}

	disks := make([]RemovableDisk, 0, len(recs))
	for _, r := range recs {
		devPath := fmt.Sprintf(`\\.\PhysicalDrive%d`, r.Number)
		name := strings.TrimSpace(r.Name)
		if name == "" {
			name = fmt.Sprintf("PhysicalDrive%d", r.Number)
		}
		tableHint := ""
		switch strings.ToUpper(strings.TrimSpace(r.Table)) {
		case "MBR":
			tableHint = "MBR"
		case "GPT":
			tableHint = "GPT"
		case "RAW":
			tableHint = "Raw"
		}
		rd := RemovableDisk{
			DevicePath:  devPath,
			BlockPath:   devPath,
			Name:        name,
			SizeBytes:   r.Size,
			SectorSize:  r.SectorSize,
			Bus:         strings.TrimSpace(r.Bus),
			TableHint:   tableHint,
			MountPoints: []string(r.Mounts),
			Labels:      []string(r.Labels),
			Removable:   true,
		}
		rd.Advice = computeDiskAdvice(&rd)
		disks = append(disks, rd)
	}
	sort.Slice(disks, func(i, j int) bool {
		return disks[i].DevicePath < disks[j].DevicePath
	})
	return disks, nil
}

// listRemovableDisksWin32 falls back to direct kernel32.dll logical-volume and
// storage-property IOCTL queries when PowerShell is unavailable.
func listRemovableDisksWin32() ([]RemovableDisk, error) {
	buf := make([]uint16, 1024)
	n, _, err := procGetLogicalDriveStringsW.Call(uintptr(len(buf)-1), uintptr(unsafe.Pointer(&buf[0])))
	if n == 0 {
		return nil, fmt.Errorf("cardprep: GetLogicalDriveStringsW: %w", err)
	}

	byDisk := make(map[uint32]*RemovableDisk)
	var unmapped []RemovableDisk
	sysDiskNum, hasSysDisk := systemPhysicalDriveNumber()

	start := 0
	for i := 0; i < int(n); i++ {
		if buf[i] != 0 {
			continue
		}
		if i > start {
			root := syscall.UTF16ToString(buf[start:i]) // e.g. "E:\\"
			u16Root, uerr := syscall.UTF16PtrFromString(root)
			if uerr == nil {
				dtype, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(u16Root)))
				if dtype == winDriveRemovable || dtype == winDriveFixed {
					volPath := `\\.\` + strings.TrimSuffix(root, `\`)
					diskNum, okNum, busName, modelName, remMedia, geomSize, secSz := probeWin32Volume(volPath)
					if okNum && hasSysDisk && diskNum == sysDiskNum {
						start = i + 1
						continue
					}
					isRemovable := dtype == winDriveRemovable || remMedia || busName == "USB" || busName == "SD" || busName == "MMC" || busName == "Thunderbolt" || busName == "1394"
					if isRemovable {
						label := queryWin32VolumeLabel(root)
						if geomSize == 0 {
							geomSize = queryWin32VolumeBytes(root)
						}
						if okNum {
							rd, exists := byDisk[diskNum]
							if !exists {
								devPath := fmt.Sprintf(`\\.\PhysicalDrive%d`, diskNum)
								if modelName == "" {
									modelName = fmt.Sprintf("PhysicalDrive%d", diskNum)
								}
								rd = &RemovableDisk{
									DevicePath: devPath,
									BlockPath:  devPath,
									Name:       modelName,
									SizeBytes:  geomSize,
									SectorSize: secSz,
									Bus:        busName,
									Removable:  true,
								}
								byDisk[diskNum] = rd
							}
							rd.MountPoints = append(rd.MountPoints, root)
							if label != "" {
								rd.Labels = append(rd.Labels, label)
							}
						} else if dtype == winDriveRemovable {
							rd := RemovableDisk{
								DevicePath:  volPath,
								BlockPath:   volPath,
								Name:        modelName,
								SizeBytes:   geomSize,
								SectorSize:  secSz,
								Bus:         busName,
								MountPoints: []string{root},
								Removable:   true,
							}
							if label != "" {
								rd.Labels = []string{label}
							}
							if rd.Name == "" {
								rd.Name = "Removable Volume " + root
							}
							unmapped = append(unmapped, rd)
						}
					}
				}
			}
		}
		start = i + 1
	}

	var out []RemovableDisk
	nums := make([]uint32, 0, len(byDisk))
	for k := range byDisk {
		nums = append(nums, k)
	}
	sort.Slice(nums, func(i, j int) bool { return nums[i] < nums[j] })
	for _, k := range nums {
		rd := *byDisk[k]
		rd.Advice = computeDiskAdvice(&rd)
		out = append(out, rd)
	}
	for _, rd := range unmapped {
		rd.Advice = computeDiskAdvice(&rd)
		out = append(out, rd)
	}
	return out, nil
}

func probeWin32Volume(volPath string) (diskNum uint32, okNum bool, bus, model string, removable bool, sizeBytes int64, sectorSize int) {
	u16, err := syscall.UTF16PtrFromString(volPath)
	if err != nil {
		return
	}
	h, err := syscall.CreateFile(
		u16,
		0, // query-only access does not require administrator privileges
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,
		nil,
		syscall.OPEN_EXISTING,
		0,
		0,
	)
	if err != nil {
		return
	}
	defer syscall.CloseHandle(h)

	// IOCTL_STORAGE_GET_DEVICE_NUMBER -> STORAGE_DEVICE_NUMBER (12 bytes)
	var sdn [12]byte
	var ret uint32
	if r, _, _ := procDeviceIoControlCard.Call(
		uintptr(h),
		ioctlStorageGetDeviceNumber,
		0, 0,
		uintptr(unsafe.Pointer(&sdn[0])), uintptr(len(sdn)),
		uintptr(unsafe.Pointer(&ret)),
		0,
	); r != 0 && ret >= 8 {
		diskNum = binary.LittleEndian.Uint32(sdn[4:8])
		okNum = true
	}

	// IOCTL_STORAGE_QUERY_PROPERTY (StorageDeviceProperty=0, PropertyStandardQuery=0)
	var query [12]byte
	var desc [512]byte
	if r, _, _ := procDeviceIoControlCard.Call(
		uintptr(h),
		ioctlStorageQueryProperty,
		uintptr(unsafe.Pointer(&query[0])), uintptr(len(query)),
		uintptr(unsafe.Pointer(&desc[0])), uintptr(len(desc)),
		uintptr(unsafe.Pointer(&ret)),
		0,
	); r != 0 && ret >= 36 {
		removable = desc[11] != 0
		vendorOff := binary.LittleEndian.Uint32(desc[12:16])
		prodOff := binary.LittleEndian.Uint32(desc[16:20])
		busType := binary.LittleEndian.Uint32(desc[28:32])
		bus = winBusTypeName(busType)
		vendor := readCStrAt(desc[:ret], vendorOff)
		prod := readCStrAt(desc[:ret], prodOff)
		model = strings.TrimSpace(strings.TrimSpace(vendor) + " " + strings.TrimSpace(prod))
	}

	// IOCTL_DISK_GET_DRIVE_GEOMETRY_EX
	var geom [64]byte
	if r, _, _ := procDeviceIoControlCard.Call(
		uintptr(h),
		ioctlDiskGetDriveGeometryEx,
		0, 0,
		uintptr(unsafe.Pointer(&geom[0])), uintptr(len(geom)),
		uintptr(unsafe.Pointer(&ret)),
		0,
	); r != 0 && ret >= 32 {
		sectorSize = int(binary.LittleEndian.Uint32(geom[20:24]))
		sizeBytes = int64(binary.LittleEndian.Uint64(geom[24:32]))
	}
	return
}

func winBusTypeName(code uint32) string {
	switch code {
	case 4:
		return "1394"
	case 7:
		return "USB"
	case 12:
		return "SD"
	case 13:
		return "MMC"
	case 17:
		return "NVMe"
	case 11:
		return "SATA"
	default:
		return ""
	}
}

func readCStrAt(buf []byte, off uint32) string {
	if off == 0 || int(off) >= len(buf) {
		return ""
	}
	sub := buf[off:]
	if idx := bytes.IndexByte(sub, 0); idx >= 0 {
		sub = sub[:idx]
	}
	return strings.TrimSpace(string(sub))
}

func queryWin32VolumeLabel(root string) string {
	u16Root, err := syscall.UTF16PtrFromString(root)
	if err != nil {
		return ""
	}
	volName := make([]uint16, 128)
	fsName := make([]uint16, 64)
	r, _, _ := procGetVolumeInformationW.Call(
		uintptr(unsafe.Pointer(u16Root)),
		uintptr(unsafe.Pointer(&volName[0])), uintptr(len(volName)),
		0, 0, 0,
		uintptr(unsafe.Pointer(&fsName[0])), uintptr(len(fsName)),
	)
	if r == 0 {
		return ""
	}
	return strings.TrimSpace(syscall.UTF16ToString(volName))
}

func queryWin32VolumeBytes(root string) int64 {
	u16Root, err := syscall.UTF16PtrFromString(root)
	if err != nil {
		return 0
	}
	var freeAvail, totalBytes, totalFree uint64
	r, _, _ := procGetDiskFreeSpaceExW.Call(
		uintptr(unsafe.Pointer(u16Root)),
		uintptr(unsafe.Pointer(&freeAvail)),
		uintptr(unsafe.Pointer(&totalBytes)),
		uintptr(unsafe.Pointer(&totalFree)),
	)
	if r == 0 {
		return 0
	}
	return int64(totalBytes)
}
