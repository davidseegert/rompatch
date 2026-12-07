package genesis

import (
	"bytes"
	"testing"
)

func TestSMDDeinterleaveExactBits(t *testing.T) {
	// 16KB flat binary with known pattern (e.g. Genesis header with "SEGA GENESIS")
	flatData := make([]byte, SMDBlockSize)
	for i := range flatData {
		flatData[i] = byte(i % 256)
	}
	copy(flatData[0x100:0x104], []byte("SEGA"))

	// Create SMD interleaved image
	smdData := InterleaveSMD(flatData)

	if !IsSMD(smdData) {
		t.Fatalf("expected IsSMD to be true")
	}

	// Deinterleave back
	recovered := DeinterleaveSMD(smdData)

	if !bytes.Equal(recovered, flatData) {
		t.Fatalf("SMD deinterleave failed: recovered bits do not match original flat dump")
	}

	// Verify "SEGA" header is intact at 0x100
	if string(recovered[0x100:0x104]) != "SEGA" {
		t.Errorf("expected 'SEGA' at 0x100, got: %s", string(recovered[0x100:0x104]))
	}
}

func TestGenesisWordSwap(t *testing.T) {
	flatData := make([]byte, 512)
	copy(flatData[0x100:0x104], []byte("SEGA"))

	swapped := SwapWords(flatData)
	if string(swapped[0x100:0x104]) != "ESAG" {
		t.Errorf("expected 'ESAG' after word swap, got: %s", string(swapped[0x100:0x104]))
	}

	if !IsWordSwapped(swapped) {
		t.Errorf("expected IsWordSwapped to be true")
	}

	normalized, modified := Normalize(swapped)
	if !modified {
		t.Errorf("expected Normalize to report modification")
	}
	if string(normalized[0x100:0x104]) != "SEGA" {
		t.Errorf("expected 'SEGA' after normalize, got: %s", string(normalized[0x100:0x104]))
	}
}
