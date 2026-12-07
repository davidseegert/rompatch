package dps

import (
	"bytes"
	"testing"

	"github.com/peplow/rompatch/pkg/patcher"
)

func TestDPS_CreateAndApply(t *testing.T) {
	source := []byte("Original SNES translation script text and tile definitions.")
	target := []byte("Modified SNES translation script text with ENGLISH DIALOGUE.")

	pData, err := Create(source, target, patcher.CreateOptions{Description: "DPS Test Patch"})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	if !Sniff(pData) {
		t.Fatalf("Sniff failed on valid DPS patch")
	}

	p := New()
	info, err := p.Info(pData)
	if err != nil {
		t.Fatalf("Info failed: %v", err)
	}
	if info.Format != patcher.FormatDPS {
		t.Errorf("expected format DPS, got %s", info.Format)
	}
	if *info.SourceSize != uint64(len(source)) {
		t.Errorf("expected source size %d, got %d", len(source), *info.SourceSize)
	}

	applied, err := p.Apply(source, pData, patcher.ApplyOptions{})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	if !bytes.Equal(applied, target) {
		t.Fatalf("applied target mismatch: %s vs %s", string(applied), string(target))
	}
}

func TestDPS_SizeMismatch(t *testing.T) {
	source := []byte("1234567890")
	target := []byte("12345ABCDE")

	pData, err := Create(source, target, patcher.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}

	p := New()
	_, err = p.Apply([]byte("short"), pData, patcher.ApplyOptions{Force: false})
	if err == nil {
		t.Fatalf("expected error on size mismatch, got nil")
	}

	applied, err := p.Apply([]byte("short"), pData, patcher.ApplyOptions{Force: true})
	if err != nil {
		t.Fatalf("forced apply should succeed: %v", err)
	}
	_ = applied
}
