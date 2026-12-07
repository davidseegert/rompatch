package ppf

import (
	"bytes"
	"testing"

	"github.com/peplow/rompatch/pkg/patcher"
)

func TestPPFRoundTripAndUndo(t *testing.T) {
	source := make([]byte, 1024)
	for i := range source {
		source[i] = byte(i)
	}

	target := make([]byte, 1024)
	copy(target, source)
	copy(target[200:250], bytes.Repeat([]byte{0x77}, 50))

	patchData, err := Create(source, target, patcher.CreateOptions{Description: "Test PPF patch"})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	p := New()
	info, err := p.Info(patchData)
	if err != nil {
		t.Fatalf("Info failed: %v", err)
	}

	if info.Description != "Test PPF patch" {
		t.Errorf("expected description 'Test PPF patch', got '%s'", info.Description)
	}

	// Apply to source gives target
	applied, err := p.Apply(source, patchData, patcher.ApplyOptions{})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if !bytes.Equal(applied, target) {
		t.Fatalf("applied != target")
	}

	// Apply to target (undo) gives original source
	reverted, err := p.Apply(target, patchData, patcher.ApplyOptions{})
	if err != nil {
		t.Fatalf("Apply (undo) failed: %v", err)
	}
	if !bytes.Equal(reverted, source) {
		t.Fatalf("reverted != source (undo failed)")
	}
}

func TestCD_EDC_ECC_Recalculation(t *testing.T) {
	// Create a valid 2352-byte CD-ROM Mode 1 sector
	sector := make([]byte, SectorSize)
	copy(sector[0:12], cdSyncPattern[:])
	sector[12] = 0x00 // Min
	sector[13] = 0x02 // Sec
	sector[14] = 0x00 // Frame
	sector[15] = 0x01 // Mode 1

	// Fill user data
	for i := 16; i < 2064; i++ {
		sector[i] = byte(i % 256)
	}

	// Calculate initial EDC and ECC
	if !RecalculateSector(sector) {
		t.Fatalf("RecalculateSector failed")
	}

	origEDC := ComputeEDC(sector[0:2064])
	if origEDC == 0 {
		t.Errorf("EDC is zero")
	}

	// Now modify 1 byte of user data
	sector[100] ^= 0xFF

	// Recalculate
	if !RecalculateSector(sector) {
		t.Fatalf("RecalculateSector failed after edit")
	}

	newEDC := ComputeEDC(sector[0:2064])
	if newEDC == origEDC {
		t.Errorf("EDC should have changed after edit")
	}
}
