//go:build !(full || service_mod)

// SPDX-License-Identifier: Apache-2.0
package main

import (
	"io"
	"os"
	"testing"

	"nknopen/internal/app"
)

func TestPublicSvcSilentDiscard(t *testing.T) {
	a := app.New(app.DefaultConfig())

	cases := []struct {
		name string
		cmd  string
		args []string
		want bool
	}{
		{name: "bare_svc", cmd: "svc", args: nil, want: true},
		{name: "svc_with_subcommand", cmd: "svc", args: []string{"set-shutter", "--value", "1"}, want: true},
		{name: "non_svc_command", cmd: "info", args: nil, want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			origOut, origErr := os.Stdout, os.Stderr
			outR, outW, err := os.Pipe()
			if err != nil {
				t.Fatalf("stdout pipe: %v", err)
			}
			errR, errW, err := os.Pipe()
			if err != nil {
				_ = outR.Close()
				_ = outW.Close()
				t.Fatalf("stderr pipe: %v", err)
			}

			os.Stdout = outW
			os.Stderr = errW
			handled, code := tryDispatchSvc(a, tc.cmd, tc.args, true)
			_ = outW.Close()
			_ = errW.Close()
			os.Stdout = origOut
			os.Stderr = origErr

			outBytes, err := io.ReadAll(outR)
			_ = outR.Close()
			if err != nil {
				t.Fatalf("read stdout: %v", err)
			}
			errBytes, err := io.ReadAll(errR)
			_ = errR.Close()
			if err != nil {
				t.Fatalf("read stderr: %v", err)
			}

			if handled != tc.want || code != 0 {
				t.Fatalf("tryDispatchSvc(%q, %v) = (%v, %d), want (%v, 0)", tc.cmd, tc.args, handled, code, tc.want)
			}
			if len(outBytes) != 0 || len(errBytes) != 0 {
				t.Fatalf("expected zero stdout/stderr bytes, got stdout=%q stderr=%q", string(outBytes), string(errBytes))
			}
		})
	}
}
