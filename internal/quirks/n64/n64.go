package n64

import (
	"bytes"
)

type EndianFormat int

const (
	FormatUnknown EndianFormat = iota
	FormatZ64                  // Native Big-Endian (0x80 0x37 0x12 0x40)
	FormatV64                  // Byte-Swapped (0x37 0x80 0x40 0x12)
	FormatN64                  // Little-Endian (0x40 0x12 0x37 0x80)
)

var (
	MagicZ64 = []byte{0x80, 0x37, 0x12, 0x40}
	MagicV64 = []byte{0x37, 0x80, 0x40, 0x12}
	MagicN64 = []byte{0x40, 0x12, 0x37, 0x80}
)

// DetectEndianFormat inspects the first 4 bytes of an N64 ROM.
func DetectEndianFormat(data []byte) EndianFormat {
	if len(data) < 4 {
		return FormatUnknown
	}
	if bytes.Equal(data[:4], MagicZ64) {
		return FormatZ64
	}
	if bytes.Equal(data[:4], MagicV64) {
		return FormatV64
	}
	if bytes.Equal(data[:4], MagicN64) {
		return FormatN64
	}
	return FormatUnknown
}

// ByteSwap16 swaps every 16-bit word (used between Z64 and V64).
func ByteSwap16(data []byte) []byte {
	out := make([]byte, len(data))
	limit := len(data) - (len(data) % 2)
	for i := 0; i < limit; i += 2 {
		out[i] = data[i+1]
		out[i+1] = data[i]
	}
	if len(data)%2 != 0 {
		out[len(data)-1] = data[len(data)-1]
	}
	return out
}

// WordSwap32 reverses every 32-bit word (used between Z64 and N64).
func WordSwap32(data []byte) []byte {
	out := make([]byte, len(data))
	limit := len(data) - (len(data) % 4)
	for i := 0; i < limit; i += 4 {
		out[i] = data[i+3]
		out[i+1] = data[i+2]
		out[i+2] = data[i+1]
		out[i+3] = data[i]
	}
	for i := limit; i < len(data); i++ {
		out[i] = data[i]
	}
	return out
}

// ToZ64 normalizes any N64 ROM format to native Big-Endian (.z64).
// Returns (normalizedData, wasModified).
func ToZ64(data []byte) ([]byte, bool) {
	fmt := DetectEndianFormat(data)
	switch fmt {
	case FormatZ64:
		return data, false
	case FormatV64:
		return ByteSwap16(data), true
	case FormatN64:
		return WordSwap32(data), true
	default:
		return data, false
	}
}

// FromZ64 converts a .z64 ROM to the target endian format.
func FromZ64(data []byte, targetFmt EndianFormat) []byte {
	switch targetFmt {
	case FormatZ64:
		return data
	case FormatV64:
		return ByteSwap16(data)
	case FormatN64:
		return WordSwap32(data)
	default:
		return data
	}
}
