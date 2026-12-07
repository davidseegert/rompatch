package arcade

import (
	"fmt"
)

// InterleaveMode represents hardware splitting / joining modes.
type InterleaveMode int

const (
	Mode16BitEvenOdd InterleaveMode = 2 // 16-bit split: Even / Odd byte (Neo Geo, Genesis, Sega System 16)
	Mode32Bit4Way    InterleaveMode = 4 // 32-bit split: 4 chips (CPS-1, CPS-2, Model 2)
)

// Split16 deinterleaves a linear 16-bit ROM stream into Even (Byte 0, 2, 4...) and Odd (Byte 1, 3, 5...) EPROM slices.
func Split16(data []byte) (even []byte, odd []byte) {
	half := (len(data) + 1) / 2
	even = make([]byte, half)
	odd = make([]byte, len(data)/2)

	eIdx, oIdx := 0, 0
	for i := 0; i < len(data); i++ {
		if (i % 2) == 0 {
			even[eIdx] = data[i]
			eIdx++
		} else {
			odd[oIdx] = data[i]
			oIdx++
		}
	}
	return even, odd
}

// Join16 interleaves Even and Odd EPROM slices into a contiguous linear 16-bit ROM stream.
func Join16(even, odd []byte) []byte {
	totalLen := len(even) + len(odd)
	out := make([]byte, totalLen)

	eIdx, oIdx := 0, 0
	for i := 0; i < totalLen; i++ {
		if (i % 2) == 0 {
			if eIdx < len(even) {
				out[i] = even[eIdx]
				eIdx++
			}
		} else {
			if oIdx < len(odd) {
				out[i] = odd[oIdx]
				oIdx++
			}
		}
	}
	return out
}

// Split32 deinterleaves a linear 32-bit ROM into 4 separate 8-bit chip slices (bytes 0, 1, 2, 3).
func Split32(data []byte) [4][]byte {
	var parts [4][]byte
	quarter := (len(data) + 3) / 4
	for k := 0; k < 4; k++ {
		parts[k] = make([]byte, 0, quarter)
	}

	for i := 0; i < len(data); i++ {
		slot := i % 4
		parts[slot] = append(parts[slot], data[i])
	}
	return parts
}

// Join32 combines 4 chip slices into a single 32-bit contiguous binary stream.
func Join32(parts [4][]byte) []byte {
	total := len(parts[0]) + len(parts[1]) + len(parts[2]) + len(parts[3])
	out := make([]byte, total)
	for i := 0; i < total; i++ {
		slot := i % 4
		chipIdx := i / 4
		if chipIdx < len(parts[slot]) {
			out[i] = parts[slot][chipIdx]
		}
	}
	return out
}

// SwapNibbles swaps high and low 4-bit nibbles for legacy arcade security chips.
func SwapNibbles(data []byte) []byte {
	out := make([]byte, len(data))
	for i, b := range data {
		out[i] = ((b & 0x0F) << 4) | ((b & 0xF0) >> 4)
	}
	return out
}

// InvertBits inverts all bits (bitwise NOT) for active-low EPROM/security lines.
func InvertBits(data []byte) []byte {
	out := make([]byte, len(data))
	for i, b := range data {
		out[i] = ^b
	}
	return out
}

// RomLayoutEntry defines an arcade chip file name, offset, size, and interleave mode.
type RomLayoutEntry struct {
	FileName string
	Offset   int
	Size     int
	Step     int // e.g. 1 (sequential), 2 (every 2nd byte), 4 (every 4th byte)
	SubIndex int // 0, 1, 2, 3
}

// AutoSplitMonolithic splits a unified patched arcade ROM into individual MAME-named files.
func AutoSplitMonolithic(monolithic []byte, layout []RomLayoutEntry) (map[string][]byte, error) {
	result := make(map[string][]byte)
	for _, entry := range layout {
		if entry.Step <= 1 {
			// Linear slice
			if entry.Offset+entry.Size > len(monolithic) {
				return nil, fmt.Errorf("layout entry %s exceeds monolithic ROM size", entry.FileName)
			}
			result[entry.FileName] = append([]byte(nil), monolithic[entry.Offset:entry.Offset+entry.Size]...)
		} else {
			// Interleaved slice
			slice := make([]byte, 0, entry.Size)
			pos := entry.Offset + entry.SubIndex
			for len(slice) < entry.Size && pos < len(monolithic) {
				slice = append(slice, monolithic[pos])
				pos += entry.Step
			}
			result[entry.FileName] = slice
		}
	}
	return result, nil
}
