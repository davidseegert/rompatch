package bsdiff

import (
	"bytes"
	"testing"

	"github.com/peplow/rompatch/pkg/patcher"
)

func TestBSDIFF_CreateAndApply(t *testing.T) {
	source := []byte("The quick brown fox jumps over the lazy dog! 1234567890")
	target := []byte("The fast golden fox leaps over the sleepy dog! 1234567890 Extra appended text.")

	pData, err := Create(source, target, patcher.CreateOptions{})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	if !Sniff(pData) {
		t.Fatalf("Sniff failed on valid BSDIFF40 patch")
	}

	p := New()
	info, err := p.Info(pData)
	if err != nil {
		t.Fatalf("Info failed: %v", err)
	}
	if info.Format != patcher.FormatBSDiff {
		t.Errorf("expected format bsdiff, got %s", info.Format)
	}
	if *info.TargetSize != uint64(len(target)) {
		t.Errorf("expected target size %d, got %d", len(target), *info.TargetSize)
	}

	applied, err := p.Apply(source, pData, patcher.ApplyOptions{})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	if !bytes.Equal(applied, target) {
		t.Fatalf("applied target mismatch: %s vs %s", string(applied), string(target))
	}
}
