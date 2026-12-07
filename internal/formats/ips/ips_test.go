package ips

import (
	"bytes"
	"testing"

	"github.com/peplow/rompatch/pkg/patcher"
)

func TestIPSRoundTripSimpleAndRLE(t *testing.T) {
	source := make([]byte, 1024)
	for i := range source {
		source[i] = byte(i % 256)
	}

	target := make([]byte, 1024)
	copy(target, source)
	// Change small range (simple record)
	copy(target[100:110], []byte("0123456789"))
	// Change RLE range (>=8 identical bytes)
	for i := 200; i < 250; i++ {
		target[i] = 0xAA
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
	// IPS without truncate stores records up to the last modified offset (250)
	if info.TargetSize == nil || *info.TargetSize != 250 {
		t.Errorf("expected max modified offset 250, got %v", *info.TargetSize)
	}

	applied, err := p.Apply(source, patchData, patcher.ApplyOptions{})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	if len(applied) != 1024 {
		t.Fatalf("expected applied size 1024, got %d", len(applied))
	}

	if !bytes.Equal(applied, target) {
		t.Errorf("applied result does not match expected target")
	}
}

func TestIPSEOFOffsetHandling(t *testing.T) {
	// Offset 0x454F46 is "EOF" in ASCII.
	// If a diff occurs precisely at 0x454F46, a naive encoder would output "EOF" as offset,
	// which causes the decoder to think it hit the end of the patch.
	source := make([]byte, 0x454F50)
	target := make([]byte, 0x454F50)
	copy(target, source)

	// Make diff start at 0x454F46
	target[0x454F46] = 0x99
	target[0x454F47] = 0x88

	patchData, err := Create(source, target, patcher.CreateOptions{})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	p := New()
	applied, err := p.Apply(source, patchData, patcher.ApplyOptions{})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	if !bytes.Equal(applied, target) {
		t.Errorf("EOF-offset handling failed: applied != target")
	}
}

func TestIPSTruncate(t *testing.T) {
	source := make([]byte, 2048)
	target := make([]byte, 1024) // truncated to 1024 bytes
	copy(target, source[:1024])
	target[50] = 0xFF

	patchData, err := Create(source, target, patcher.CreateOptions{})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	p := New()
	applied, err := p.Apply(source, patchData, patcher.ApplyOptions{})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	if len(applied) != 1024 {
		t.Fatalf("expected truncated size 1024, got %d", len(applied))
	}
	if !bytes.Equal(applied, target) {
		t.Errorf("applied != target on truncated ROM")
	}
}

func TestIPSLimit16MB(t *testing.T) {
	oversizedSource := make([]byte, MaxROMSize+1)
	target := make([]byte, 100)

	_, err := Create(oversizedSource, target, patcher.CreateOptions{})
	if err == nil {
		t.Errorf("expected error for source > 16MB")
	}
}
