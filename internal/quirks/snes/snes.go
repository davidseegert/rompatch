package snes

import (
	"github.com/peplow/rompatch/internal/checksum"
)

const HeaderSize = 512

// HasHeader returns true if the ROM has a 512-byte copier header (len % 1024 == 512).
func HasHeader(data []byte) bool {
	return len(data) >= HeaderSize && len(data)%1024 == HeaderSize
}

// StripHeader removes the 512-byte copier header if present.
func StripHeader(data []byte) []byte {
	if HasHeader(data) {
		return data[HeaderSize:]
	}
	return data
}

// InsertHeader prepends a 512-byte zeroed copier header.
func InsertHeader(data []byte) []byte {
	headered := make([]byte, len(data)+HeaderSize)
	copy(headered[HeaderSize:], data)
	return headered
}

// AdaptForExpectedCRC checks if stripping or inserting a 512-byte header matches the expected CRC32.
// Returns (adaptedData, wasModified, matched).
func AdaptForExpectedCRC(data []byte, expectedCRC uint32) ([]byte, bool, bool) {
	currentCRC := checksum.CRC32IEEE(data)
	if currentCRC == expectedCRC {
		return data, false, true
	}

	// Try stripping 512-byte header
	if HasHeader(data) {
		stripped := data[HeaderSize:]
		if checksum.CRC32IEEE(stripped) == expectedCRC {
			return stripped, true, true
		}
	}

	// Try prepending 512 zeroed bytes
	if len(data)%1024 == 0 {
		headered := InsertHeader(data)
		if checksum.CRC32IEEE(headered) == expectedCRC {
			return headered, true, true
		}
	}

	return data, false, false
}
