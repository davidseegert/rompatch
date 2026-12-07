package wonderswan

import (
	"bytes"
	"testing"

	"github.com/peplow/rompatch/internal/checksum"
)

func TestWonderSwanHeaderDetectionAndAdapt(t *testing.T) {
	// Unheadered WonderSwan ROM (e.g. 512KB)
	unheadered := make([]byte, 512*1024)
	for i := range unheadered {
		unheadered[i] = byte(i % 256)
	}

	if HasHeader(unheadered) {
		t.Fatalf("expected HasHeader to be false for unheadered WS ROM")
	}

	// Headered WS ROM
	headered := InsertHeader(unheadered)
	if !HasHeader(headered) {
		t.Fatalf("expected HasHeader to be true for headered WS ROM")
	}

	// Strip header
	stripped := StripHeader(headered)
	if !bytes.Equal(stripped, unheadered) {
		t.Fatalf("StripHeader failed: stripped != unheadered")
	}

	// Smart matching: patch expects unheadered WS ROM
	expCRC := checksum.CRC32IEEE(unheadered)
	adapted, modified, matched := AdaptForExpectedCRC(headered, expCRC)
	if !matched || !modified {
		t.Fatalf("expected smart matching to succeed")
	}
	if !bytes.Equal(adapted, unheadered) {
		t.Fatalf("adapted != unheadered")
	}
}
