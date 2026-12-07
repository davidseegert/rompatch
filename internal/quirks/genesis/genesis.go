package genesis

import (
	"bytes"
)

const (
	SMDHeaderSize = 512
	SMDBlockSize  = 16384
	SMDHalfBlock  = 8192
)

// IsSMD checks if data has a Super Magic Drive interleaved header.
func IsSMD(data []byte) bool {
	if len(data) < SMDHeaderSize+SMDBlockSize {
		return false
	}
	if (len(data)-SMDHeaderSize)%SMDBlockSize != 0 {
		return false
	}
	return data[8] == 0xAA && data[9] == 0xBB
}

// DeinterleaveSMD strips the 512-byte SMD header and de-interleaves 16KB blocks into a flat .bin stream.
func DeinterleaveSMD(data []byte) []byte {
	if !IsSMD(data) {
		return data
	}

	payload := data[SMDHeaderSize:]
	numBlocks := len(payload) / SMDBlockSize
	out := make([]byte, numBlocks*SMDBlockSize)

	for b := 0; b < numBlocks; b++ {
		srcBlock := payload[b*SMDBlockSize : (b+1)*SMDBlockSize]
		dstBlock := out[b*SMDBlockSize : (b+1)*SMDBlockSize]

		evenHalf := srcBlock[:SMDHalfBlock]
		oddHalf := srcBlock[SMDHalfBlock:]

		for i := 0; i < SMDHalfBlock; i++ {
			dstBlock[2*i] = evenHalf[i]
			dstBlock[2*i+1] = oddHalf[i]
		}
	}

	return out
}

// InterleaveSMD creates an SMD interleaved image with a 512-byte header from flat binary data.
func InterleaveSMD(data []byte) []byte {
	numBlocks := len(data) / SMDBlockSize
	out := make([]byte, SMDHeaderSize+numBlocks*SMDBlockSize)

	// Populate standard SMD header
	out[1] = 0x03
	out[8] = 0xAA
	out[9] = 0xBB

	dstOffset := SMDHeaderSize
	for b := 0; b < numBlocks; b++ {
		srcBlock := data[b*SMDBlockSize : (b+1)*SMDBlockSize]
		dstBlock := out[dstOffset : dstOffset+SMDBlockSize]

		for i := 0; i < SMDHalfBlock; i++ {
			dstBlock[i] = srcBlock[2*i]
			dstBlock[SMDHalfBlock+i] = srcBlock[2*i+1]
		}
		dstOffset += SMDBlockSize
	}

	return out
}

// IsWordSwapped checks if a Genesis ROM has little-endian swapped words (e.g. "ESAG" at 0x100).
func IsWordSwapped(data []byte) bool {
	if len(data) >= 0x104 {
		if bytes.Equal(data[0x100:0x104], []byte("ESAG")) {
			return true
		}
	}
	if len(data) >= 0x108 {
		if bytes.Equal(data[0x104:0x108], []byte("ESAG")) {
			return true
		}
	}
	return false
}

// SwapWords swaps pairs of adjacent bytes (Motorola 68000 endian conversion).
func SwapWords(data []byte) []byte {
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

// Normalize applies SMD deinterleaving and word-swapping if detected.
func Normalize(data []byte) ([]byte, bool) {
	modified := false
	cur := data

	if IsSMD(cur) {
		cur = DeinterleaveSMD(cur)
		modified = true
	}

	if IsWordSwapped(cur) {
		cur = SwapWords(cur)
		modified = true
	}

	return cur, modified
}
