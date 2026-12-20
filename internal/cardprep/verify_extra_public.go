//go:build !full

// SPDX-License-Identifier: Apache-2.0
// Public clean-room cardprep build hook (no internal triggers).
package cardprep

func detectExtraAutoBackup(_ string, _ map[string]string, _ *CardVerifyReport) {}
