//go:build !darwin && !windows

// Package cardprep enumerates removable and USB/SD physical block devices on
// Linux via /sys/block and /proc/mounts (zero external dependencies).
package cardprep

import (
	"bufio"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// ListRemovableDisks enumerates removable block devices (USB card readers and
// SD/MMC cards) on Linux via /sys/block, excluding virtual devices and any disk
// hosting the root filesystem. On non-Linux Unix targets it returns nil, nil.
func ListRemovableDisks() ([]RemovableDisk, error) {
	if runtime.GOOS != "linux" {
		return nil, nil
	}

	entries, err := os.ReadDir("/sys/block")
	if err != nil {
		return nil, err
	}
	mountsByDev, rootDevs := parseLinuxProcMounts("/proc/mounts")

	var disks []RemovableDisk
	for _, ent := range entries {
		name := ent.Name()
		if isLinuxVirtualBlock(name) {
			continue
		}
		sysDir := filepath.Join("/sys/block", name)
		sectors, err := readSysInt64(filepath.Join(sysDir, "size"))
		if err != nil || sectors <= 0 {
			continue // empty card reader slot or unreadable
		}
		sizeBytes := sectors * 512

		removable := readSysTrim(filepath.Join(sysDir, "removable")) == "1"
		resolved, _ := filepath.EvalSymlinks(sysDir)
		isUSB := strings.Contains(resolved, "/usb")
		isSD := strings.HasPrefix(name, "mmcblk") && strings.EqualFold(readSysTrim(filepath.Join(sysDir, "device", "type")), "SD")
		if !removable && !isUSB && !isSD {
			continue
		}

		// Never list a device backing the OS root mount.
		if isLinuxRootDisk(name, rootDevs) {
			continue
		}

		secSz, err := readSysInt64(filepath.Join(sysDir, "queue", "logical_block_size"))
		if err != nil || secSz <= 0 {
			secSz = int64(RequiredSectorSize)
		}

		vendor := readSysTrim(filepath.Join(sysDir, "device", "vendor"))
		model := readSysTrim(filepath.Join(sysDir, "device", "model"))
		if model == "" {
			model = readSysTrim(filepath.Join(sysDir, "device", "name"))
		}
		displayName := strings.TrimSpace(vendor + " " + model)
		if displayName == "" {
			displayName = name
		}

		bus := "Block"
		switch {
		case isUSB:
			bus = "USB"
		case strings.HasPrefix(name, "mmcblk"):
			bus = "SD/MMC"
		case strings.HasPrefix(name, "nvme"):
			bus = "NVMe"
		}

		devPath := "/dev/" + name
		mounts := collectLinuxDiskMounts(name, mountsByDev)
		rd := RemovableDisk{
			DevicePath:  devPath,
			BlockPath:   devPath,
			Name:        displayName,
			SizeBytes:   sizeBytes,
			SectorSize:  int(secSz),
			Bus:         bus,
			MountPoints: mounts,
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

func isLinuxVirtualBlock(name string) bool {
	for _, pfx := range []string{"loop", "ram", "dm-", "zram", "sr", "fd", "md", "nbd", "mtdblock"} {
		if strings.HasPrefix(name, pfx) {
			return true
		}
	}
	return false
}

func readSysTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func readSysInt64(path string) (int64, error) {
	s := readSysTrim(path)
	if s == "" {
		return 0, os.ErrNotExist
	}
	return strconv.ParseInt(s, 10, 64)
}

func parseLinuxProcMounts(path string) (mountsByDev map[string][]string, rootDevs map[string]bool) {
	mountsByDev = make(map[string][]string)
	rootDevs = make(map[string]bool)
	f, err := os.Open(path)
	if err != nil {
		return mountsByDev, rootDevs
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		dev := fields[0]
		mp := unescapeLinuxMount(fields[1])
		if !strings.HasPrefix(dev, "/dev/") {
			continue
		}
		if realDev, err := filepath.EvalSymlinks(dev); err == nil && strings.HasPrefix(realDev, "/dev/") {
			dev = realDev
		}
		mountsByDev[dev] = append(mountsByDev[dev], mp)
		if mp == "/" || mp == "/boot" || mp == "/boot/efi" {
			rootDevs[dev] = true
		}
	}
	return mountsByDev, rootDevs
}

func isLinuxRootDisk(diskName string, rootDevs map[string]bool) bool {
	for dev := range rootDevs {
		if linuxDevBelongsToDisk(dev, diskName) {
			return true
		}
	}
	return false
}

func collectLinuxDiskMounts(diskName string, mountsByDev map[string][]string) []string {
	var out []string
	seen := make(map[string]bool)
	for dev, mps := range mountsByDev {
		if !linuxDevBelongsToDisk(dev, diskName) {
			continue
		}
		for _, mp := range mps {
			if !seen[mp] {
				seen[mp] = true
				out = append(out, mp)
			}
		}
	}
	sort.Strings(out)
	return out
}

func linuxDevBelongsToDisk(devPath, diskName string) bool {
	base := "/dev/" + diskName
	if devPath == base {
		return true
	}
	if !strings.HasPrefix(devPath, base) {
		return false
	}
	rest := devPath[len(base):]
	if len(rest) == 0 {
		return true
	}
	// Partition suffixes: sdb1, nvme0n1p1, mmcblk0p1.
	if rest[0] == 'p' && len(rest) > 1 {
		rest = rest[1:]
	}
	for i := 0; i < len(rest); i++ {
		if rest[i] < '0' || rest[i] > '9' {
			return false
		}
	}
	return true
}

func unescapeLinuxMount(s string) string {
	s = strings.ReplaceAll(s, `\040`, " ")
	s = strings.ReplaceAll(s, `\011`, "\t")
	s = strings.ReplaceAll(s, `\012`, "\n")
	s = strings.ReplaceAll(s, `\134`, `\`)
	return s
}
