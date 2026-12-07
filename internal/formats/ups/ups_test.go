package ups

import (
	"bytes"
	"errors"
	"testing"

	"github.com/peplow/rompatch/pkg/patcher"
)

func TestUPSRoundTrip(t *testing.T) {
	source := make([]byte, 2048)
	for i := range source {
		source[i] = byte(i % 127)
	}

	target := make([]byte, 2500) // target expands
	copy(target[:2048], source)
	// Modify chunks
	for i := 500; i < 600; i++ {
		target[i] ^= 0x55
	}
	// Append new data
	for i := 2048; i < 2500; i++ {
		target[i] = byte(i)
	}

	patchData, err := Create(source, target, patcher.CreateOptions{})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	p := New()
	info, err := p.Info(patchData)
	if err != nil {
		t.Fatalf("Info failed: %v", err)
	}

	if *info.SourceSize != 2048 || *info.TargetSize != 2500 {
		t.Errorf("size mismatch: src=%d, tgt=%d", *info.SourceSize, *info.TargetSize)
	}

	applied, err := p.Apply(source, patchData, patcher.ApplyOptions{})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	if !bytes.Equal(applied, target) {
		t.Fatalf("applied != target")
	}
}

func TestUPSCRCMismatch(t *testing.T) {
	source := []byte("Base source buffer for testing UPS checksums")
	target := []byte("Patched target buffer for testing UPS checksums")

	patchData, err := Create(source, target, patcher.CreateOptions{})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	p := New()
	badSource := []byte("Wrong source buffer for testing UPS checksums")

	_, err = p.Apply(badSource, patchData, patcher.ApplyOptions{})
	if err == nil {
		t.Fatalf("expected error on mismatched source")
	}
	if !errors.Is(err, patcher.ErrChecksumMismatch) {
		t.Errorf("expected ErrChecksumMismatch, got: %v", err)
	}
}
