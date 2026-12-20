// SPDX-License-Identifier: Apache-2.0
//go:build !darwin && !linux

package z8

import "os"

func detectDirFreeGB(_ string) (uint32, bool) {
	return 0, false
}

func enableDirectFileIO(_ *os.File) error {
	return nil
}
