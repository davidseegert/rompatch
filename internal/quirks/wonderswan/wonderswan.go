package wonderswan

import (
	"github.com/peplow/rompatch/internal/checksum"
)

const HeaderSize = 512

// HasHeader returns true if the WonderSwan/WSC ROM has a 512-byte dumper header.
func HasHeader(data []byte) bool {
	return len(data) >= HeaderSize && len(data)%1024 == HeaderSize
}

// StripHeader strips the 512-byte dumper header if present.
func StripHeader(data []byte) []byte {
	if HasHeader(data) {
		return data[HeaderSize:]
	}
	return data
}

// InsertHeader prepends a 512-byte zeroed dumper header.
func InsertHeader(data []byte) []byte {
	headered := make([]byte, len(data)+HeaderSize)
	copy(headered[HeaderSize:], data)
	return headered
}

// AdaptForExpectedCRC auto-adapts WS/WSC ROM to match expected CRC32 by stripping/inserting header.
func AdaptForExpectedCRC(data []byte, expectedCRC uint32) ([]byte, bool, bool) {
	currentCRC := checksum.CRC32IEEE(data)
	if currentCRC == expectedCRC {
		return data, false, true
	}

	if HasHeader(data) {
		stripped := data[HeaderSize:]
		if checksum.CRC32IEEE(stripped) == expectedCRC {
			return stripped, true, true
		}
	}

	if len(data)%1024 == 0 {
		headered := InsertHeader(data)
		if checksum.CRC32IEEE(headered) == expectedCRC {
			return headered, true, true
		}
	}

	return data, false, false
}
