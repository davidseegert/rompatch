package checksum

import (
	"testing"
)

func TestGameBoyHeaderChecksum(t *testing.T) {
	rom := make([]byte, 0x0200)
	copy(rom[0x0104:0x0108], GBNintendoLogo)
	copy(rom[0x0134:0x0144], []byte("TESTGAME"))
	rom[0x0147] = 0x01 // MBC1
	rom[0x0148] = 0x00 // 32KB
	rom[0x0149] = 0x00 // No RAM

	if !IsGameBoyROM(rom) {
		t.Fatalf("expected IsGameBoyROM to be true")
	}

	chk, updated := FixGBHeaderChecksum(rom)
	if !updated {
		t.Fatalf("expected checksum to be updated")
	}

	// Verify boot ROM check: (sum(0x0134..0x014C) of (chk - b - 1)) + chk_byte == 0
	var verify byte = 0
	for i := 0x0134; i <= 0x014C; i++ {
		verify = verify - rom[i] - 1
	}
	if verify != chk {
		t.Errorf("verification mismatch: got 0x%02X, expected 0x%02X", verify, chk)
	}

	// Running again should not update since it is already correct
	_, updatedSecond := FixGBHeaderChecksum(rom)
	if updatedSecond {
		t.Errorf("expected updated to be false on already-valid checksum")
	}
}

func TestGBAHeaderChecksum(t *testing.T) {
	rom := make([]byte, 0x0200)
	copy(rom[0x0004:0x0008], GBANintendoLogo)
	copy(rom[0x00A0:0x00AC], []byte("TESTGBAGAME"))
	copy(rom[0x00AC:0x00B0], []byte("AGBE"))

	if !IsGBAROM(rom) {
		t.Fatalf("expected IsGBAROM to be true")
	}

	chk, updated := FixGBAHeaderChecksum(rom)
	if !updated {
		t.Fatalf("expected checksum to be updated")
	}

	// Verify GBA complement check formula
	var sum byte = 0
	for i := 0x00A0; i <= 0x00BC; i++ {
		sum -= rom[i]
	}
	expectedChk := (sum - 0x19) & 0xFF
	if expectedChk != chk {
		t.Errorf("expected 0x%02X, got 0x%02X", expectedChk, chk)
	}

	// Running again should not update
	_, updatedSecond := FixGBAHeaderChecksum(rom)
	if updatedSecond {
		t.Errorf("expected updated to be false on second run")
	}
}
