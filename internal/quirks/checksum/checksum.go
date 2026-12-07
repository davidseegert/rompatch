package checksum

import (
	"bytes"
)

var (
	// GBNintendoLogo is the first 4 bytes of Nintendo logo in Game Boy cartridge header (0x0104..0x0107)
	GBNintendoLogo = []byte{0xCE, 0xED, 0x66, 0x66}

	// GBANintendoLogo is the first 4 bytes of Nintendo logo in GBA cartridge header (0x0004..0x0007)
	GBANintendoLogo = []byte{0x24, 0xFF, 0xAE, 0x51}
)

// IsGameBoyROM checks whether the ROM has a Game Boy header.
func IsGameBoyROM(data []byte) bool {
	if len(data) < 0x0150 {
		return false
	}
	return bytes.Equal(data[0x0104:0x0108], GBNintendoLogo)
}

// FixGBHeaderChecksum recalculates the 8-bit complement header checksum at 0x014D.
// Checksum formula: sum from 0x0134 to 0x014C of (chk - byte - 1).
func FixGBHeaderChecksum(data []byte) (byte, bool) {
	if len(data) < 0x0150 {
		return 0, false
	}

	var chk byte = 0
	for i := 0x0134; i <= 0x014C; i++ {
		chk = chk - data[i] - 1
	}

	old := data[0x014D]
	data[0x014D] = chk
	return chk, old != chk
}

// IsGBAROM checks whether the ROM has a Game Boy Advance header.
func IsGBAROM(data []byte) bool {
	if len(data) < 0x00C0 {
		return false
	}
	return bytes.Equal(data[0x0004:0x0008], GBANintendoLogo)
}

// FixGBAHeaderChecksum recalculates the complement check at 0x00BD.
// Checksum formula: chk = -(sum from 0x00A0 to 0x00BC) - 0x19.
func FixGBAHeaderChecksum(data []byte) (byte, bool) {
	if len(data) < 0x00C0 {
		return 0, false
	}

	var chk byte = 0
	for i := 0x00A0; i <= 0x00BC; i++ {
		chk = chk - data[i]
	}
	chk = (chk - 0x19) & 0xFF

	old := data[0x00BD]
	data[0x00BD] = chk
	return chk, old != chk
}
