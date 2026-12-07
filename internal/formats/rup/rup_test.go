package rup

import (
	"bytes"
	"crypto/md5"
	"testing"

	"github.com/peplow/rompatch/pkg/patcher"
)

func TestRUP_CreateAndApply(t *testing.T) {
	source := []byte("Hello World! This is an original N64 or SNES ROM buffer.")
	target := []byte("Hello Patcher! This is a modified N64 or SNES ROM buffer with extra content.")

	pData, err := Create(source, target, patcher.CreateOptions{Description: "Test RUP Patch"})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	p := New()
	info, err := p.Info(pData)
	if err != nil {
		t.Fatalf("Info failed: %v", err)
	}
	if info.Format != patcher.FormatRUP {
		t.Errorf("expected format RUP, got %s", info.Format)
	}
	if *info.SourceSize != uint64(len(source)) {
		t.Errorf("expected source size %d, got %d", len(source), *info.SourceSize)
	}
	if *info.TargetSize != uint64(len(target)) {
		t.Errorf("expected target size %d, got %d", len(target), *info.TargetSize)
	}

	applied, err := p.Apply(source, pData, patcher.ApplyOptions{})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	if !bytes.Equal(applied, target) {
		t.Fatalf("applied target does not match expected target")
	}
}

func TestRUP_ChecksumMismatch(t *testing.T) {
	source := []byte("Clean base ROM")
	target := []byte("Hacked ROM data")

	pData, err := Create(source, target, patcher.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}

	wrongSource := []byte("Corrupted base")
	p := New()
	_, err = p.Apply(wrongSource, pData, patcher.ApplyOptions{Force: false})
	if err == nil {
		t.Fatal("expected error on mismatched source MD5, got nil")
	}

	// Should succeed when force is true
	applied, err := p.Apply(wrongSource, pData, patcher.ApplyOptions{Force: true})
	if err != nil {
		t.Fatalf("forced apply should not fail on checksum: %v", err)
	}
	_ = applied
}

func TestRUP_N64EndiannessDetection(t *testing.T) {
	// N64 ROM header magic is 0x80371240 (Big-Endian)
	srcBE := []byte{0x80, 0x37, 0x12, 0x40, 0x00, 0x00, 0x00, 0x0F, 0x11, 0x22, 0x33, 0x44}
	tgtBE := []byte{0x80, 0x37, 0x12, 0x40, 0x00, 0x00, 0x00, 0x0F, 0x99, 0x88, 0x77, 0x66}

	// Create patch
	pData, err := Create(srcBE, tgtBE, patcher.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}

	// Set romType to 4 (n64) in the patch data
	parsed, err := Parse(pData)
	if err != nil {
		t.Fatal(err)
	}
	parsed.Files[0].RomType = 4 // n64
	parsed.Files[0].SourceMD5 = md5.Sum(srcBE)

	// Now try applying with byte-swapped (.v64) source
	srcBS := []byte{0x37, 0x80, 0x40, 0x12, 0x00, 0x00, 0x0F, 0x00, 0x22, 0x11, 0x44, 0x33}

	p := New()
	applied, err := p.Apply(srcBS, pData, patcher.ApplyOptions{})
	if err != nil {
		t.Fatalf("N64 auto-endian conversion failed: %v", err)
	}
	if !bytes.Equal(applied, tgtBE) {
		t.Errorf("applied N64 result mismatch")
	}
}
