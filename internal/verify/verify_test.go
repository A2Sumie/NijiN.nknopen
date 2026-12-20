package verify

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

// TestRegression81 runs the full protocol, SAPP, and LENSFF regression suite and
// asserts both that every check passes and that the suite is exactly 81 checks.
func TestRegression81(t *testing.T) {
	if Count() != 81 {
		t.Fatalf("suite has %d checks, want 81", Count())
	}
	for _, r := range RunAll() {
		if r.Err != nil {
			t.Errorf("[%02d] %s/%s: %v", r.ID, r.Group, r.Name, r.Err)
		}
	}
}

// TestSummaryPrints keeps the human-readable report exercised.
func TestSummaryPrints(t *testing.T) {
	report, pass, total := Summary(RunAll())
	if pass != total {
		t.Fatalf("summary %d/%d\n%s", pass, total, report)
	}
	if len(report) == 0 {
		t.Fatal("empty report")
	}
}

// TestRecordedOpcodeSummaryMatchesFixture verifies that the compact recorded
// opcode summary stays in lockstep with data/opcode_dataset.json.
func TestRecordedOpcodeSummaryMatchesFixture(t *testing.T) {
	raw, err := os.ReadFile("data/opcode_dataset.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var d datasetFile
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}
	if len(d.OpCodesSeen) != len(recordedOpcodesSeen) {
		t.Fatalf("opcodes_seen len=%d want %d", len(recordedOpcodesSeen), len(d.OpCodesSeen))
	}
	want := map[uint16]bool{}
	for _, s := range d.OpCodesSeen {
		var v uint64
		fmt.Sscanf(strings.TrimPrefix(s, "0x"), "%x", &v)
		want[uint16(v)] = true
	}
	for _, c := range recordedOpcodesSeen {
		if !want[c] {
			t.Fatalf("unexpected opcode 0x%04x in recordedOpcodesSeen", c)
		}
		delete(want, c)
	}
	if len(want) != 0 {
		t.Fatalf("missing %d opcodes from recordedOpcodesSeen", len(want))
	}
	total := 0
	for _, cs := range d.OpCodes {
		total += len(cs)
	}
	if total != recordedCallsiteCount {
		t.Fatalf("recordedCallsiteCount=%d want %d", recordedCallsiteCount, total)
	}
}
