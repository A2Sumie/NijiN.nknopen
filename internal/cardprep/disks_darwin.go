//go:build darwin

// Package cardprep enumerates removable and external physical storage devices
// on macOS using diskutil XML plists (zero external dependencies).
package cardprep

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ListRemovableDisks enumerates external physical drives and built-in removable
// card readers (e.g. USB/Thunderbolt CFexpress or SDXC slots) on macOS while
// excluding the internal fixed system SSD and virtual disk images.
func ListRemovableDisks() ([]RemovableDisk, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, "diskutil", "list", "-plist", "physical").Output()
	if err != nil {
		return nil, fmt.Errorf("cardprep: diskutil list physical: %w", err)
	}
	root, err := parseApplePlist(out)
	if err != nil {
		return nil, fmt.Errorf("cardprep: parse diskutil list plist: %w", err)
	}
	rootDict, ok := root.(map[string]any)
	if !ok {
		return nil, nil
	}
	entries, _ := rootDict["AllDisksAndPartitions"].([]any)
	if len(entries) == 0 {
		return nil, nil
	}

	var disks []RemovableDisk
	for _, item := range entries {
		dmap, ok := item.(map[string]any)
		if !ok {
			continue
		}
		devID := plistString(dmap, "DeviceIdentifier")
		if devID == "" || plistBool(dmap, "OSInternal") {
			continue
		}

		infoOut, ierr := exec.CommandContext(ctx, "diskutil", "info", "-plist", devID).Output()
		if ierr != nil {
			continue
		}
		infoVal, perr := parseApplePlist(infoOut)
		if perr != nil {
			continue
		}
		info, ok := infoVal.(map[string]any)
		if !ok {
			continue
		}

		if plistBool(info, "OSInternalMedia") {
			continue
		}
		virt := plistString(info, "VirtualOrPhysical")
		bus := plistString(info, "BusProtocol")
		if strings.EqualFold(virt, "Virtual") || strings.EqualFold(bus, "Disk Image") {
			continue
		}

		internal := plistBool(info, "Internal")
		removable := plistBool(info, "Removable") || plistBool(info, "RemovableMedia")
		remOrExt := plistBool(info, "RemovableMediaOrExternalDevice")
		if internal && !removable && !remOrExt {
			continue
		}

		sizeBytes := plistInt64(info, "TotalSize")
		if sizeBytes == 0 {
			sizeBytes = plistInt64(dmap, "Size")
		}
		sectorSize := int(plistInt64(info, "DeviceBlockSize"))
		name := strings.TrimSpace(plistString(info, "MediaName"))
		if name == "" {
			name = strings.TrimSpace(plistString(info, "IORegistryEntryName"))
		}
		if name == "" {
			name = devID
		}

		content := plistString(info, "Content")
		if content == "" {
			content = plistString(dmap, "Content")
		}
		tableHint := darwinTableHint(content)

		var mounts []string
		var labels []string
		seenMount := make(map[string]bool)
		addMount := func(mp, vol string) {
			// Preserve internal and trailing spaces (e.g. "/Volumes/NIKON Z 8  ")
			// because Nikon cameras format FAT32/exFAT labels padded with spaces.
			mp = strings.Trim(mp, "\r\n")
			vol = strings.Trim(vol, "\r\n")
			if strings.TrimSpace(mp) != "" && !seenMount[mp] {
				seenMount[mp] = true
				mounts = append(mounts, mp)
			}
			if strings.TrimSpace(vol) != "" {
				labels = append(labels, vol)
			}
		}

		addMount(plistString(info, "MountPoint"), plistString(info, "VolumeName"))
		if parts, ok := dmap["Partitions"].([]any); ok {
			for _, p := range parts {
				pmap, ok := p.(map[string]any)
				if !ok {
					continue
				}
				addMount(plistString(pmap, "MountPoint"), plistString(pmap, "VolumeName"))
			}
		}

		rd := RemovableDisk{
			DevicePath:  "/dev/r" + devID,
			BlockPath:   "/dev/" + devID,
			Name:        name,
			SizeBytes:   sizeBytes,
			SectorSize:  sectorSize,
			Bus:         bus,
			TableHint:   tableHint,
			MountPoints: mounts,
			Labels:      dedupStrings(labels),
			Removable:   true,
		}
		rd.Advice = computeDiskAdvice(&rd)
		disks = append(disks, rd)
	}

	sort.Slice(disks, func(i, j int) bool {
		return darwinDiskOrderKey(disks[i].BlockPath) < darwinDiskOrderKey(disks[j].BlockPath)
	})
	return disks, nil
}

func darwinTableHint(content string) string {
	switch content {
	case "GUID_partition_scheme":
		return "GPT"
	case "FDisk_partition_scheme":
		return "MBR"
	default:
		return ""
	}
}

func darwinDiskOrderKey(blockPath string) int {
	s := strings.TrimPrefix(blockPath, "/dev/disk")
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return 1 << 30
}

func dedupStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func plistString(m map[string]any, k string) string {
	v, _ := m[k].(string)
	return v
}

func plistBool(m map[string]any, k string) bool {
	v, _ := m[k].(bool)
	return v
}

func plistInt64(m map[string]any, k string) int64 {
	v, _ := m[k].(int64)
	return v
}

// parseApplePlist decodes an Apple XML Property List into native Go values
// (map[string]any, []any, string, int64, float64, bool) using encoding/xml.
func parseApplePlist(data []byte) (any, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false
	for {
		tok, err := dec.Token()
		if err != nil {
			if err == io.EOF {
				return nil, nil
			}
			return nil, err
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if start.Name.Local == "plist" {
			return parsePlistFirstChild(dec)
		}
	}
}

func parsePlistFirstChild(dec *xml.Decoder) (any, error) {
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			return parsePlistValue(dec, t)
		case xml.EndElement:
			return nil, nil
		}
	}
}

func parsePlistValue(dec *xml.Decoder, start xml.StartElement) (any, error) {
	switch start.Name.Local {
	case "dict":
		m := make(map[string]any)
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			switch t := tok.(type) {
			case xml.EndElement:
				return m, nil
			case xml.StartElement:
				if t.Name.Local != "key" {
					if err := dec.Skip(); err != nil {
						return nil, err
					}
					continue
				}
				var key string
				if err := dec.DecodeElement(&key, &t); err != nil {
					return nil, err
				}
				val, err := parsePlistNextValue(dec)
				if err != nil {
					return nil, err
				}
				m[key] = val
			}
		}
	case "array":
		var arr []any
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			switch t := tok.(type) {
			case xml.EndElement:
				return arr, nil
			case xml.StartElement:
				val, err := parsePlistValue(dec, t)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
		}
	case "string", "date", "data":
		var s string
		if err := dec.DecodeElement(&s, &start); err != nil {
			return nil, err
		}
		return s, nil
	case "integer":
		var s string
		if err := dec.DecodeElement(&s, &start); err != nil {
			return nil, err
		}
		n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		if err != nil {
			return int64(0), nil
		}
		return n, nil
	case "real":
		var s string
		if err := dec.DecodeElement(&s, &start); err != nil {
			return nil, err
		}
		f, _ := strconv.ParseFloat(strings.TrimSpace(s), 64)
		return f, nil
	case "true":
		if err := dec.Skip(); err != nil {
			return nil, err
		}
		return true, nil
	case "false":
		if err := dec.Skip(); err != nil {
			return nil, err
		}
		return false, nil
	default:
		if err := dec.Skip(); err != nil {
			return nil, err
		}
		return nil, nil
	}
}

func parsePlistNextValue(dec *xml.Decoder) (any, error) {
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			return parsePlistValue(dec, t)
		case xml.EndElement:
			return nil, io.ErrUnexpectedEOF
		}
	}
}
