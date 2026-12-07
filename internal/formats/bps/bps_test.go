package bps

import (
	"bytes"
	"errors"
	"testing"

	"github.com/peplow/rompatch/pkg/patcher"
)

func TestBPSVLIEncodingDecoding(t *testing.T) {
	testValues := []uint64{
		0, 1, 63, 127, 128, 255, 256, 16383, 16384, 65535, 65536, 1000000, 0xFFFFFFFF,
	}

	for _, val := range testValues {
		buf := new(bytes.Buffer)
		if err := WriteVLI(buf, val); err != nil {
			t.Fatalf("WriteVLI failed for %d: %v", val, err)
		}

		decoded, err := ReadVLI(buf)
		if err != nil {
			t.Fatalf("ReadVLI failed for %d: %v", val, err)
		}

		if decoded != val {
			t.Errorf("VLI mismatch: encoded %d, decoded %d", val, decoded)
		}
	}
}

func TestBPSAllActionTypesRoundTrip(t *testing.T) {
	// Build source with repeated patterns and distinct sections
	source := make([]byte, 4096)
	for i := range source {
		source[i] = byte(i % 128)
	}

	target := make([]byte, 4096)
	// Action 0: SourceRead (unchanged bytes)
	copy(target[:1000], source[:1000])

	// Action 1: TargetRead (new bytes)
	for i := 1000; i < 1500; i++ {
		target[i] = 0xEE
	}

	// Action 2: SourceCopy (copy bytes from another offset in source)
	copy(target[1500:2000], source[500:1000])

	// Action 3: TargetCopy (repeat an existing sequence in target)
	copy(target[2000:3000], target[1000:2000])

	// Unchanged remainder
	copy(target[3000:], source[3000:])

	patchData, err := Create(source, target, patcher.CreateOptions{Description: "Test BPS actions"})
	if err != nil {
		t.Fatalf("Create BPS failed: %v", err)
	}

	p := New()
	info, err := p.Info(patchData)
	if err != nil {
		t.Fatalf("Info failed: %v", err)
	}

	if *info.SourceSize != uint64(len(source)) {
		t.Errorf("source size mismatch: got %d, want %d", *info.SourceSize, len(source))
	}
	if *info.TargetSize != uint64(len(target)) {
		t.Errorf("target size mismatch: got %d, want %d", *info.TargetSize, len(target))
	}

	applied, err := p.Apply(source, patchData, patcher.ApplyOptions{})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	if !bytes.Equal(applied, target) {
		t.Fatalf("applied != target")
	}
}

func TestBPSCRCMismatchTriggering(t *testing.T) {
	source := []byte("Original source ROM buffer for testing BPS checksums")
	target := []byte("Patched target ROM buffer for testing BPS checksums")

	patchData, err := Create(source, target, patcher.CreateOptions{})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	p := New()

	// 1. Corrupted source triggers ErrChecksumMismatch
	corruptedSource := []byte("Corrupted source buffer that does not match original")
	_, err = p.Apply(corruptedSource, patchData, patcher.ApplyOptions{Force: false})
	if err == nil {
		t.Fatalf("expected error on mismatched source")
	}
	if !errors.Is(err, patcher.ErrChecksumMismatch) {
		t.Errorf("expected ErrChecksumMismatch, got: %v", err)
	}

	// 2. Force flag overrides source mismatch
	_, err = p.Apply(corruptedSource, patchData, patcher.ApplyOptions{Force: true})
	// Force ignores source mismatch (might error on target mismatch, but not source)
	if errors.Is(err, patcher.ErrChecksumMismatch) {
		var cErr *patcher.ChecksumMismatchError
		if errors.As(err, &cErr) && cErr.Type == "source" {
			t.Errorf("force flag should have bypassed source checksum mismatch")
		}
	}

	// 3. Corrupt patch trailer triggers ErrInvalidPatch
	corruptedPatch := make([]byte, len(patchData))
	copy(corruptedPatch, patchData)
	corruptedPatch[len(corruptedPatch)-1] ^= 0xFF

	_, err = p.Apply(source, corruptedPatch, patcher.ApplyOptions{})
	if err == nil {
		t.Fatalf("expected error on corrupt patch checksum")
	}
	if !errors.Is(err, patcher.ErrInvalidPatch) {
		t.Errorf("expected ErrInvalidPatch, got: %v", err)
	}
}
