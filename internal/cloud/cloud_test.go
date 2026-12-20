package cloud

import (
	"errors"
	"strings"
	"testing"
)

func TestRequestPreparation(t *testing.T) {
	BaseURL = "https://example.invalid/"
	defer func() { BaseURL = "" }()
	cfg := DefaultConfig()
	cfg.Login, cfg.Password = "u@example.com", "pw"
	c := NewClient(cfg)

	req, err := c.KGDRequest(KGDStreams[1])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(req.Body, "action=2hR6") || !strings.Contains(req.Body, "Param00=liHX") {
		t.Fatalf("body %q", req.Body)
	}
	if !strings.HasPrefix(req.URL, BaseURL) || !strings.Contains(req.URL, "etext=") {
		t.Fatalf("url %q", req.URL)
	}
	if strings.Contains(req.URL[len(BaseURL):], "%25") {
		t.Fatal("etext escaped twice")
	}
}

func TestCloudDisabled(t *testing.T) {
	c := NewClient(DefaultConfig())
	req, err := c.AccountInfo()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Do(req); !errors.Is(err, ErrDisabled) {
		t.Fatalf("want ErrDisabled, got %v", err)
	}
}

func TestParseResponse(t *testing.T) {
	body := "Accident Err 03: 00FF\nDetail: shutter\nDate Time: 2026-02-03" +
		strings.Repeat("-", 61) +
		"1, 2, 3, 4, 5, 6, 7, 8\x86error exists|no error|no error|no error|no error|no error|no error|no error"
	r := ParseResponse([]byte(body))
	if len(r.Errors) != 1 || r.Errors[0].Seq != 3 || r.Errors[0].Code != "0FF" {
		t.Fatalf("errors %+v", r.Errors)
	}
	if len(r.Vectors) != 1 || r.Vectors[0].Nums != "1, 2, 3, 4, 5, 6, 7, 8" {
		t.Fatalf("vectors %+v", r.Vectors)
	}
	if len(r.Blocks) != 2 {
		t.Fatalf("blocks %+v", r.Blocks)
	}
	if r.Blocks[1].Write.Opcode != 0xfdb2 || r.Blocks[1].Verify.Opcode != 0xfeb2 {
		t.Fatalf("block opcodes %+v", r.Blocks[1])
	}
}

func TestEULAAcceptance(t *testing.T) {
	a := EULAAccept("1.0")
	if !a.Accepted || a.Version != "1.0" {
		t.Fatalf("%+v", a)
	}
	if !strings.Contains(EULAText, "非 Nikon 官方") {
		t.Fatal("EULA text missing the non-affiliation statement")
	}
}
