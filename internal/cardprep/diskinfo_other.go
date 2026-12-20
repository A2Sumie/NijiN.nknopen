//go:build !darwin && !linux && !windows

// Package cardprep fallback geometry query for other platforms (regular files).
package cardprep

import "os"

func queryDiskGeometry(f *os.File) (size int64, sectorSize int, err error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, 0, err
	}
	return fi.Size(), RequiredSectorSize, nil
}
