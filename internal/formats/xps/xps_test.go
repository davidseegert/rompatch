package xps

import (
	"bytes"
	"testing"

	"github.com/peplow/rompatch/pkg/patcher"
)

func TestXPS_CreateAndApply(t *testing.T) {
	source := []byte("Headerless SNES ROM content for XPS testing.")
	target := []byte("Headerless SNES ROM content with patched translation dialogue.")

	pData, err := Create(source, target, patcher.CreateOptions{Description: "XPS Test"})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	if !Sniff(pData) {
		t.Fatalf("Sniff failed on XPS patch")
	}

	p := New()
	info, err := p.Info(pData)
	if err != nil {
		t.Fatalf("Info failed: %v", err)
	}
	if info.Format != patcher.FormatXPS {
		t.Errorf("expected format XPS, got %s", info.Format)
	}

	applied, err := p.Apply(source, pData, patcher.ApplyOptions{})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	if !bytes.Equal(applied, target) {
		t.Fatalf("applied target mismatch")
	}
}

func TestXPS_CopierHeaderHandling(t *testing.T) {
	// Source with 512-byte header (1024 bytes ROM + 512 bytes header = 1536 bytes, 1536 % 1024 == 512)
	header := make([]byte, CopierHeaderSize)
	for i := range header {
		header[i] = 0xAA
	}
	realData := make([]byte, 1024)
	copy(realData, []byte("Real game data"))

	sourceWithHeader := append(header, realData...)
	cleanTarget := make([]byte, 1024)
	copy(cleanTarget, realData)
	copy(cleanTarget[200:250], bytes.Repeat([]byte{0xEE}, 50))

	// Create patch: source has header, target does not
	pData, err := Create(sourceWithHeader, cleanTarget, patcher.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}

	p := New()
	// Apply with source that does NOT have a header: patch flags say source has header, so it auto-adapts
	cleanSource := realData
	applied, err := p.Apply(cleanSource, pData, patcher.ApplyOptions{})
	if err != nil {
		t.Fatalf("copier header auto-adaptation failed: %v", err)
	}
	if !bytes.Equal(applied, cleanTarget) {
		t.Fatalf("target mismatch with copier header flags")
	}
}
