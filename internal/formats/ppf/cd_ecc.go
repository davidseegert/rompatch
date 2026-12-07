package ppf

import (
	"encoding/binary"
)

const (
	SectorSize = 2352
)

var cdSyncPattern = [12]byte{
	0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00,
}

var edcTable [256]uint32

func init() {
	for i := 0; i < 256; i++ {
		entry := uint32(i)
		for j := 0; j < 8; j++ {
			if (entry & 1) != 0 {
				entry = (entry >> 1) ^ 0xD8018001
			} else {
				entry >>= 1
			}
		}
		edcTable[i] = entry
	}
}

// ComputeEDC computes standard CD-ROM 32-bit EDC checksum over sector data.
func ComputeEDC(data []byte) uint32 {
	var edc uint32 = 0
	for _, b := range data {
		edc = (edc >> 8) ^ edcTable[(edc^uint32(b))&0xFF]
	}
	return edc
}

// Galois Field GF(2^8) tables for CD-ROM Reed-Solomon P/Q ECC.
var (
	eccGFLog [256]uint8
	eccGFExp [512]uint8
)

func init() {
	var val uint32 = 1
	for i := 0; i < 255; i++ {
		eccGFExp[i] = uint8(val)
		eccGFExp[i+255] = uint8(val)
		eccGFLog[val] = uint8(i)
		val <<= 1
		if (val & 0x100) != 0 {
			val ^= 0x11D // P(x) = x^8 + x^4 + x^3 + x^2 + 1
		}
	}
	eccGFLog[0] = 0
}

func gfMul(a, b uint8) uint8 {
	if a == 0 || b == 0 {
		return 0
	}
	return eccGFExp[uint16(eccGFLog[a])+uint16(eccGFLog[b])]
}

// ComputePQParity generates 172 bytes P-parity and 104 bytes Q-parity for a 2352-byte sector.
func ComputePQParity(sector []byte) {
	if len(sector) < SectorSize {
		return
	}

	// P-Parity: 86 sequences (43 cols x 2 rows)
	for seq := 0; seq < 86; seq++ {
		col := seq / 2
		row := seq % 2
		var p0, p1 uint8
		for i := 0; i < 24; i++ {
			idx := 12 + ((col+i*43)%43)*2 + row
			b := sector[idx]
			p0 ^= b
			p1 ^= gfMul(b, eccGFExp[i])
		}
		sector[2076+seq] = p0
		sector[2076+86+seq] = p1
	}

	// Q-Parity: 52 sequences (26 cols x 2 rows)
	for seq := 0; seq < 52; seq++ {
		col := seq / 2
		row := seq % 2
		var q0, q1 uint8
		for i := 0; i < 43; i++ {
			idx := 12 + ((col+i*44)%111)*2 + row
			var b uint8
			if idx < 2076+172 {
				b = sector[idx]
			}
			q0 ^= b
			q1 ^= gfMul(b, eccGFExp[i])
		}
		sector[2248+seq] = q0
		sector[2248+52+seq] = q1
	}
}

// IsValidSync checks if the first 12 bytes match CD-ROM sync pattern.
func IsValidSync(sector []byte) bool {
	if len(sector) < 12 {
		return false
	}
	for i := 0; i < 12; i++ {
		if sector[i] != cdSyncPattern[i] {
			return false
		}
	}
	return true
}

// RecalculateSector updates EDC and ECC for a raw 2352-byte CD-ROM sector (Mode 1 or Mode 2 Form 1).
func RecalculateSector(sector []byte) bool {
	if len(sector) < SectorSize || !IsValidSync(sector) {
		return false
	}

	mode := sector[15]

	if mode == 1 {
		// Mode 1: EDC over bytes 0..2063
		edc := ComputeEDC(sector[0:2064])
		binary.LittleEndian.PutUint32(sector[2064:2068], edc)
		// Zero padding at 2068..2075
		for i := 2068; i < 2076; i++ {
			sector[i] = 0
		}
		// P/Q Parity
		ComputePQParity(sector)
		return true
	} else if mode == 2 {
		// Mode 2 Form 1 (submode bit 5 == 0 in sector[18]): EDC over bytes 16..2071
		submode := sector[18]
		isForm2 := (submode & 0x20) != 0

		if !isForm2 {
			// Mode 2 Form 1 (Standard PS1 / Saturn XA data sector)
			edc := ComputeEDC(sector[16:2072])
			binary.LittleEndian.PutUint32(sector[2072:2076], edc)
			ComputePQParity(sector)
			return true
		} else {
			// Mode 2 Form 2 (XA audio/video) - optional EDC over 16..2347
			edc := ComputeEDC(sector[16:2348])
			binary.LittleEndian.PutUint32(sector[2348:2352], edc)
			return true
		}
	}

	return false
}

// RecalculateModifiedSectors inspects touched offsets and recalculates EDC/ECC for any affected 2352-byte CD sectors.
func RecalculateModifiedSectors(image []byte, touchedSectors map[uint64]bool) int {
	recalculated := 0
	for secIdx := range touchedSectors {
		offset := secIdx * SectorSize
		if offset+SectorSize <= uint64(len(image)) {
			sector := image[offset : offset+SectorSize]
			if RecalculateSector(sector) {
				recalculated++
			}
		}
	}
	return recalculated
}
