package hdiff

import (
	"bytes"
	"testing"

	"github.com/peplow/rompatch/pkg/patcher"
)

func TestHDIFF_CreateAndApply(t *testing.T) {
	source := []byte("Initial binary payload for PC port or decomp project.")
	target := []byte("Initial binary payload for PC port with updated textures and sound assets.")

	pData, err := Create(source, target, patcher.CreateOptions{})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	if !Sniff(pData) {
		t.Fatalf("Sniff failed on HDIFF patch")
	}

	p := New()
	info, err := p.Info(pData)
	if err != nil {
		t.Fatalf("Info failed: %v", err)
	}
	if info.Format != patcher.FormatHDiff {
		t.Errorf("expected format hdiff, got %s", info.Format)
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
