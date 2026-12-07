package tests

import (
	"bytes"
	"testing"

	"github.com/peplow/rompatch/internal/arcade"
	"github.com/peplow/rompatch/internal/database"
	"github.com/peplow/rompatch/internal/media"
	"github.com/peplow/rompatch/internal/modern"
)

func TestTask4_AtmosphereAndLuma(t *testing.T) {
	// NSO executable dummy header
	nso := make([]byte, 0x100)
	copy(nso[:4], modern.NSOMagic)

	// IPS32 patch: change byte at 0x80 to 0x42
	patch := []byte("IPS32\x00\x00\x00\x80\x00\x01\x42EEOF")

	patched, err := modern.AtmospherePatch(nso, patch)
	if err != nil {
		t.Fatalf("AtmospherePatch failed: %v", err)
	}
	if patched[0x80] != 0x42 {
		t.Fatalf("AtmospherePatch did not modify offset 0x80")
	}

	buildID := modern.ExtractBuildID(nso)
	if len(buildID) == 0 {
		t.Fatalf("ExtractBuildID returned empty")
	}
}

func TestTask4_PlayStationSFO(t *testing.T) {
	// Minimal valid PARAM.SFO dummy
	sfo := make([]byte, 100)
	copy(sfo[:4], "\x00PSF")
	sfo[0x04] = 0x01
	sfo[0x05] = 0x01
	// key table at 0x30, data table at 0x50, 1 entry
	sfo[0x08] = 0x30
	sfo[0x0C] = 0x50
	sfo[0x10] = 0x01

	// Entry 0: keyOff 0, dataType 0x0204 (str), dataLen 8, maxLen 16, valOff 0
	sfo[20] = 0 // keyOff
	sfo[22] = 0x04
	sfo[23] = 0x02 // dataType 0x0204
	sfo[24] = 8    // dataLen
	sfo[28] = 16   // maxLen
	sfo[32] = 0    // valOff

	// Key at 0x30: "TITLE_ID\0"
	copy(sfo[0x30:], "TITLE_ID\x00")
	// Value at 0x50: "PCSB0001\0"
	copy(sfo[0x50:], "PCSB0001\x00")

	parsed, err := modern.ParseSFO(sfo)
	if err != nil {
		t.Fatalf("ParseSFO failed: %v", err)
	}
	if parsed.Entries["TITLE_ID"] != "PCSB0001" {
		t.Fatalf("expected PCSB0001, got %v", parsed.Entries["TITLE_ID"])
	}

	updated, err := modern.UpdateSFOValue(sfo, "TITLE_ID", "PCSB9999")
	if err != nil {
		t.Fatalf("UpdateSFOValue failed: %v", err)
	}
	parsed2, _ := modern.ParseSFO(updated)
	if parsed2.Entries["TITLE_ID"] != "PCSB9999" {
		t.Fatalf("expected PCSB9999, got %v", parsed2.Entries["TITLE_ID"])
	}
}

func TestTask4_MultiBinCueAndCSO(t *testing.T) {
	cueText := `FILE "track1.bin" BINARY
  TRACK 01 MODE1/2352
    INDEX 01 00:00:00
FILE "track2.bin" BINARY
  TRACK 02 AUDIO
    PREGAP 00:02:00
    INDEX 01 00:00:00`

	sheet, err := media.ParseCue(cueText)
	if err != nil {
		t.Fatalf("ParseCue failed: %v", err)
	}
	if len(sheet.Tracks) != 2 {
		t.Fatalf("expected 2 tracks, got %d", len(sheet.Tracks))
	}

	t1 := []byte("Track1Data")
	t2 := []byte("Track2Data")
	merged, err := media.MergeMultiBin(sheet, map[string][]byte{
		"track1.bin": t1,
		"track2.bin": t2,
	})
	if err != nil {
		t.Fatalf("MergeMultiBin failed: %v", err)
	}
	if len(merged) < len(t1)+len(t2) {
		t.Fatalf("merged image too small")
	}

	// Test CSO compression / decompression
	isoDummy := make([]byte, 4096)
	for i := range isoDummy {
		isoDummy[i] = byte(i % 127)
	}
	cso, err := media.CompressCSO(isoDummy, 2048)
	if err != nil {
		t.Fatalf("CompressCSO failed: %v", err)
	}
	if !media.IsCSO(cso) {
		t.Fatalf("CompressCSO output not recognized as CSO")
	}
	decomp, err := media.DecompressCSO(cso)
	if err != nil {
		t.Fatalf("DecompressCSO failed: %v", err)
	}
	if !bytes.Equal(decomp, isoDummy) {
		t.Fatalf("DecompressCSO data mismatch")
	}
}

func TestTask4_ArcadeEPROMManagement(t *testing.T) {
	// 16-bit split / join
	original16 := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66}
	even, odd := arcade.Split16(original16)
	if !bytes.Equal(even, []byte{0x11, 0x33, 0x55}) || !bytes.Equal(odd, []byte{0x22, 0x44, 0x66}) {
		t.Fatalf("Split16 mismatch: even=%v odd=%v", even, odd)
	}
	joined16 := arcade.Join16(even, odd)
	if !bytes.Equal(joined16, original16) {
		t.Fatalf("Join16 mismatch")
	}

	// 32-bit split / join
	original32 := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	parts32 := arcade.Split32(original32)
	joined32 := arcade.Join32(parts32)
	if !bytes.Equal(joined32, original32) {
		t.Fatalf("Join32 mismatch")
	}

	// Nibble swap
	nib := arcade.SwapNibbles([]byte{0xAB, 0xCD})
	if !bytes.Equal(nib, []byte{0xBA, 0xDC}) {
		t.Fatalf("SwapNibbles mismatch: %v", nib)
	}

	// Auto-splitting layout
	monolithic := []byte{0x11, 0x22, 0x33, 0x44}
	layout := []arcade.RomLayoutEntry{
		{FileName: "rom_even.bin", Offset: 0, Size: 2, Step: 2, SubIndex: 0},
		{FileName: "rom_odd.bin", Offset: 0, Size: 2, Step: 2, SubIndex: 1},
	}
	splitMap, err := arcade.AutoSplitMonolithic(monolithic, layout)
	if err != nil {
		t.Fatalf("AutoSplitMonolithic failed: %v", err)
	}
	if !bytes.Equal(splitMap["rom_even.bin"], []byte{0x11, 0x33}) {
		t.Fatalf("rom_even mismatch: %v", splitMap["rom_even.bin"])
	}
	if !bytes.Equal(splitMap["rom_odd.bin"], []byte{0x22, 0x44}) {
		t.Fatalf("rom_odd mismatch: %v", splitMap["rom_odd.bin"])
	}
}

func TestTask4_DatabaseMatchingAndDiagnostics(t *testing.T) {
	datXML := []byte(`<?xml version="1.0"?>
<datafile>
  <header>
    <name>Super Nintendo Entertainment System</name>
  </header>
  <game name="Super Mario World (USA)">
    <rom name="smw_usa.sfc" size="524288" crc="B19ED489" md5="cdd3c8c3732297873e86e0882195f128" sha1="6b47bfde7b5310a0129d5b0c95240be6d5b058a9" />
  </game>
</datafile>`)

	db := database.NewDatabase()
	if err := db.LoadDAT(datXML); err != nil {
		t.Fatalf("LoadDAT failed: %v", err)
	}

	// Check diagnostic message
	diag := db.DiagnoseMismatch([]byte("DummyContent"), 0xB19ED489)
	if len(diag) == 0 {
		t.Fatalf("DiagnoseMismatch returned empty")
	}
}
