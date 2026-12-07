package tests

import (
	"bytes"
	"testing"

	"github.com/peplow/rompatch/internal/checksum"
	"github.com/peplow/rompatch/internal/engine"
	"github.com/peplow/rompatch/internal/formats/bps"
	"github.com/peplow/rompatch/internal/formats/ips"
	"github.com/peplow/rompatch/internal/quirks/snes"
	"github.com/peplow/rompatch/pkg/patcher"
)

func TestIntegrationIPSWonderSwanTranslation(t *testing.T) {
	// Original unheadered WonderSwan ROM (512KB)
	wsROM := make([]byte, 512*1024)
	copy(wsROM[0x1000:0x1020], []byte("JAPANESE_ORIGINAL_SCRIPT_DATA_HERE"))

	// Translated WonderSwan target ROM
	wsTarget := make([]byte, 512*1024)
	copy(wsTarget, wsROM)
	copy(wsTarget[0x1000:0x1020], []byte("ENGLISH_TRANSLATION_SCRIPT_DATA!"))

	// Create IPS translation patch
	patchBytes, err := ips.Create(wsROM, wsTarget, patcher.CreateOptions{})
	if err != nil {
		t.Fatalf("failed to create IPS patch: %v", err)
	}

	// Apply using engine
	res, err := engine.Apply(wsROM, patchBytes, "translation.ips", "", patcher.ApplyOptions{})
	if err != nil {
		t.Fatalf("engine.Apply failed: %v", err)
	}

	if !bytes.Equal(res.Target, wsTarget) {
		t.Fatalf("patched WonderSwan ROM does not match expected translated target")
	}

	if string(res.Target[0x1000:0x1020]) != "ENGLISH_TRANSLATION_SCRIPT_DATA!" {
		t.Errorf("expected translated string, got: %s", string(res.Target[0x1000:0x1020]))
	}
}

func TestIntegrationBPSSNESAutoCopierHeaderRemoval(t *testing.T) {
	// Clean unheadered SNES ROM (1MB = 1048576 bytes)
	cleanSNES := make([]byte, 1024*1024)
	for i := range cleanSNES {
		cleanSNES[i] = byte((i * 31) % 256)
	}

	// Modified SNES target ROM (hack/translation)
	targetSNES := make([]byte, 1024*1024)
	copy(targetSNES, cleanSNES)
	copy(targetSNES[0x8000:0x8040], []byte("MODIFIED_SNES_GAMEPLAY_ROUTINE_PATCHED_HERE_FOR_ROM_HACK_TESTING"))

	// Create BPS patch against clean unheadered ROM
	bpsPatch, err := bps.Create(cleanSNES, targetSNES, patcher.CreateOptions{Description: "SNES Hack"})
	if err != nil {
		t.Fatalf("failed to create BPS patch: %v", err)
	}

	// Simulate user providing a HEADERED SNES ROM (copier header prepended, size 1048576 + 512 bytes)
	headeredSNES := snes.InsertHeader(cleanSNES)

	// Apply patch to headered SNES ROM with quirks enabled
	res, err := engine.Apply(headeredSNES, bpsPatch, "snes_hack.bps", "", patcher.ApplyOptions{NoQuirks: false})
	if err != nil {
		t.Fatalf("engine.Apply failed with auto header detection: %v", err)
	}

	// Verify that header removal quirk was triggered
	foundQuirk := false
	for _, act := range res.SourceQuirks.Actions {
		if act == "stripped 512-byte SNES copier header to match patch CRC32" {
			foundQuirk = true
			break
		}
	}
	if !foundQuirk {
		t.Errorf("expected SNES header stripping quirk to be recorded in report: %v", res.SourceQuirks.Actions)
	}

	// Verify target matches exact clean target without header
	if !bytes.Equal(res.Target, targetSNES) {
		t.Fatalf("result does not match clean target SNES ROM")
	}

	// Verify MD5/SHA-1 matches No-Intro database hash standards
	expectedTargetMD5 := checksum.MD5(targetSNES)
	expectedTargetSHA1 := checksum.SHA1(targetSNES)

	actualMD5 := checksum.MD5(res.Target)
	actualSHA1 := checksum.SHA1(res.Target)

	if actualMD5 != expectedTargetMD5 {
		t.Errorf("MD5 mismatch: got %s, want %s", actualMD5, expectedTargetMD5)
	}
	if actualSHA1 != expectedTargetSHA1 {
		t.Errorf("SHA-1 mismatch: got %s, want %s", actualSHA1, expectedTargetSHA1)
	}
}
