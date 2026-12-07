package snes

import (
	"bytes"
	"testing"

	"github.com/peplow/rompatch/internal/checksum"
)

func TestSNESHeaderDetectionAndAdapt(t *testing.T) {
	// Unheadered SNES ROM (size % 1024 == 0)
	unheadered := make([]byte, 1024*1024)
	for i := range unheadered {
		unheadered[i] = byte(i % 256)
	}

	if HasHeader(unheadered) {
		t.Fatalf("expected HasHeader to be false for unheadered ROM")
	}

	// Headered SNES ROM (size % 1024 == 512)
	headered := InsertHeader(unheadered)
	if !HasHeader(headered) {
		t.Fatalf("expected HasHeader to be true for headered ROM")
	}
	if len(headered) != len(unheadered)+512 {
		t.Fatalf("expected headered length %d, got %d", len(unheadered)+512, len(headered))
	}

	// Stripping header
	stripped := StripHeader(headered)
	if !bytes.Equal(stripped, unheadered) {
		t.Fatalf("StripHeader failed: stripped != original unheadered ROM")
	}

	// Smart matching: patch expects unheadered CRC32, but user provided headered ROM
	expectedCRC := checksum.CRC32IEEE(unheadered)
	adapted, modified, matched := AdaptForExpectedCRC(headered, expectedCRC)
	if !matched || !modified {
		t.Fatalf("expected smart matching to succeed and report modification")
	}
	if !bytes.Equal(adapted, unheadered) {
		t.Fatalf("adapted data != unheadered ROM")
	}

	// Smart matching: patch expects headered CRC32, but user provided unheadered ROM
	expectedHeaderedCRC := checksum.CRC32IEEE(headered)
	adapted2, modified2, matched2 := AdaptForExpectedCRC(unheadered, expectedHeaderedCRC)
	if !matched2 || !modified2 {
		t.Fatalf("expected smart matching to succeed and insert header")
	}
	if !bytes.Equal(adapted2, headered) {
		t.Fatalf("adapted data != headered ROM")
	}
}
