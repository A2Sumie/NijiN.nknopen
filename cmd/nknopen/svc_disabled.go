//go:build !(full || service_mod)

// SPDX-License-Identifier: Apache-2.0
package main

import "nknopen/internal/app"

func tryDispatchSvc(_ *app.App, cmd string, _ []string, _ bool) (bool, int) {
	if cmd == "svc" {
		return true, 0
	}
	return false, 0
}
