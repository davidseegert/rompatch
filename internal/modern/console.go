package modern

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/peplow/rompatch/internal/checksum"
	"github.com/peplow/rompatch/internal/formats/ips"
	"github.com/peplow/rompatch/pkg/patcher"
)

// Atmosphère ExeFS IPS32/IPS64 patches:
// File naming: <BUILD_ID>.ips (e.g. 0100000000010000/exefs/main.ips or build_id.ips)
// IPS patches applied directly to Nintendo Switch NSO/NRO executable binaries.
// NSO0 header structure:
// Bytes 0..3: "NSO0"
// Bytes 0x08..0x0C: Flags
// Bytes 0x10..0x30: Text, Ro, Data segments (FileOffset, MemoryOffset, DecompressedSize)
// Bytes 0x40..0x60: Module name / Build ID (SHA-256 of text/ro/data or compiler build id)
// NRO0 header structure:
// Bytes 0x10..0x14: "NRO0"
// Bytes 0x18..0x1C: Size
// Bytes 0x40..0x60: Build ID

const (
	NSOMagic = "NSO0"
	NROMagic = "NRO0"
)

// IsNSO checks if data starts with NSO0 header.
func IsNSO(data []byte) bool {
	return len(data) >= 16 && string(data[:4]) == NSOMagic
}

// IsNRO checks if data contains NRO0 header at offset 0x10.
func IsNRO(data []byte) bool {
	return len(data) >= 0x20 && string(data[0x10:0x14]) == NROMagic
}

// ExtractBuildID returns hex-encoded build ID from NSO0 or NRO0 executable.
func ExtractBuildID(data []byte) string {
	if IsNSO(data) && len(data) >= 0x60 {
		return fmt.Sprintf("%02X", data[0x40:0x60])
	}
	if IsNRO(data) && len(data) >= 0x60 {
		return fmt.Sprintf("%02X", data[0x40:0x60])
	}
	// Fallback to SHA256 of first 16KB
	chk := checksum.CalculateAll(data)
	return chk.SHA256[:32]
}

// AtmospherePatch applies an Atmosphère IPS32/IPS64 or standard IPS patch to an NSO/NRO binary
// and updates the executable header size if necessary.
func AtmospherePatch(source []byte, patchData []byte) ([]byte, error) {
	var target []byte
	var err error

	if ips.Sniff32(patchData) {
		p := ips.New32()
		target, err = p.Apply(source, patchData, patcher.ApplyOptions{})
	} else if ips.Sniff64(patchData) {
		p := ips.New64()
		target, err = p.Apply(source, patchData, patcher.ApplyOptions{})
	} else if len(patchData) >= 5 && string(patchData[:5]) == ips.Magic {
		p := ips.New()
		target, err = p.Apply(source, patchData, patcher.ApplyOptions{})
	} else {
		return nil, &patcher.InvalidPatchError{Reason: "unknown atmosphere IPS patch format"}
	}

	if err != nil {
		return nil, err
	}

	// Update NSO / NRO header if target expanded
	if IsNSO(target) && len(target) > len(source) {
		// Update data segment size in NSO header (segment 2 at 0x28)
		dataSegOffset := binary.LittleEndian.Uint32(target[0x20:0x24])
		if uint32(len(target)) > dataSegOffset {
			newDecompSize := uint32(len(target)) - dataSegOffset
			binary.LittleEndian.PutUint32(target[0x28:0x2C], newDecompSize)
		}
	} else if IsNRO(target) && len(target) > len(source) {
		// Update NRO size at offset 0x18
		binary.LittleEndian.PutUint32(target[0x18:0x1C], uint32(len(target)))
	}

	return target, nil
}

// -------------------------------------------------------------
// Nintendo 3DS Luma3DS code.ips / code.bin & ExeFS
// -------------------------------------------------------------

// ExeFS Section Header
type ExeFSSection struct {
	Name   [8]byte
	Offset uint32
	Size   uint32
}

type ExeFSHeader struct {
	Sections [8]ExeFSSection
	Reserved [32]byte
	Hashes   [8][32]byte // Section SHA-256 hashes
}

// ParseExeFS reads 3DS ExeFS header.
func ParseExeFS(data []byte) (*ExeFSHeader, error) {
	if len(data) < 512 {
		return nil, &patcher.InvalidPatchError{Reason: "ExeFS header too short"}
	}
	r := bytes.NewReader(data[:512])
	var hdr ExeFSHeader
	if err := binary.Read(r, binary.LittleEndian, &hdr); err != nil {
		return nil, err
	}
	return &hdr, nil
}

// ApplyLumaCodePatch applies Luma3DS code.ips / differential patch onto ExeFS code.bin.
func ApplyLumaCodePatch(codeBin []byte, patchData []byte) ([]byte, error) {
	if len(patchData) >= 5 && (string(patchData[:5]) == ips.Magic || ips.Sniff32(patchData)) {
		if ips.Sniff32(patchData) {
			return ips.New32().Apply(codeBin, patchData, patcher.ApplyOptions{})
		}
		return ips.New().Apply(codeBin, patchData, patcher.ApplyOptions{})
	}
	return nil, &patcher.InvalidPatchError{Reason: "unsupported Luma3DS code patch format"}
}

// -------------------------------------------------------------
// PlayStation PARAM.SFO (PS Vita, PS3, PS4, PSP)
// -------------------------------------------------------------

const (
	SFOMagic = "\x00PSF"
)

type SFOEntry struct {
	Key      string
	DataType uint16 // 0x0004: UTF-8, 0x0204: UTF-8 (null-terminated), 0x0404: uint32
	Value    any
}

type SFO struct {
	Entries map[string]any
}

// ParseSFO parses a PlayStation PARAM.SFO file.
func ParseSFO(data []byte) (*SFO, error) {
	if len(data) < 20 || string(data[:4]) != SFOMagic {
		return nil, &patcher.InvalidPatchError{Reason: "missing \\0PSF magic"}
	}

	keyTableOff := binary.LittleEndian.Uint32(data[0x08:0x0C])
	dataTableOff := binary.LittleEndian.Uint32(data[0x0C:0x10])
	totalEntries := binary.LittleEndian.Uint32(data[0x10:0x14])

	entries := make(map[string]any)
	idx := 20
	for i := uint32(0); i < totalEntries; i++ {
		if idx+16 > len(data) {
			break
		}
		keyOff := binary.LittleEndian.Uint16(data[idx : idx+2])
		dataType := binary.LittleEndian.Uint16(data[idx+2 : idx+4])
		dataLen := binary.LittleEndian.Uint32(data[idx+4 : idx+8])
		valOff := binary.LittleEndian.Uint32(data[idx+12 : idx+16])
		idx += 16

		// Extract key
		kp := int(keyTableOff) + int(keyOff)
		endKp := kp
		for endKp < len(data) && data[endKp] != 0 {
			endKp++
		}
		key := string(data[kp:endKp])

		// Extract value
		vp := int(dataTableOff) + int(valOff)
		if vp+int(dataLen) <= len(data) {
			rawVal := data[vp : vp+int(dataLen)]
			if dataType == 0x0404 && len(rawVal) >= 4 {
				entries[key] = binary.LittleEndian.Uint32(rawVal)
			} else {
				entries[key] = string(bytes.TrimRight(rawVal, "\x00"))
			}
		}
	}

	return &SFO{Entries: entries}, nil
}

// UpdateSFOValue modifies a string or uint32 value in PARAM.SFO byte buffer.
func UpdateSFOValue(sfoData []byte, targetKey string, newVal string) ([]byte, error) {
	if len(sfoData) < 20 || string(sfoData[:4]) != SFOMagic {
		return nil, &patcher.InvalidPatchError{Reason: "invalid SFO"}
	}
	keyTableOff := binary.LittleEndian.Uint32(sfoData[0x08:0x0C])
	dataTableOff := binary.LittleEndian.Uint32(sfoData[0x0C:0x10])
	totalEntries := binary.LittleEndian.Uint32(sfoData[0x10:0x14])

	idx := 20
	for i := uint32(0); i < totalEntries; i++ {
		if idx+16 > len(sfoData) {
			break
		}
		keyOff := binary.LittleEndian.Uint16(sfoData[idx : idx+2])
		maxLen := binary.LittleEndian.Uint32(sfoData[idx+8 : idx+12])
		valOff := binary.LittleEndian.Uint32(sfoData[idx+12 : idx+16])
		idx += 16

		kp := int(keyTableOff) + int(keyOff)
		endKp := kp
		for endKp < len(sfoData) && sfoData[endKp] != 0 {
			endKp++
		}
		key := string(sfoData[kp:endKp])

		if key == targetKey {
			vp := int(dataTableOff) + int(valOff)
			// Overwrite in place up to maxLen
			writeLen := len(newVal)
			if writeLen > int(maxLen)-1 {
				writeLen = int(maxLen) - 1
			}
			for j := 0; j < int(maxLen); j++ {
				if j < writeLen {
					sfoData[vp+j] = newVal[j]
				} else {
					sfoData[vp+j] = 0
				}
			}
			return sfoData, nil
		}
	}
	return sfoData, fmt.Errorf("key not found in SFO: %s", targetKey)
}
