package scene

import (
	"bytes"
	"encoding/binary"

	"github.com/peplow/rompatch/pkg/patcher"
)

// EarthBound Patcher (.ebp) format:
// Specialized format created by PK Hack community for EarthBound (SNES) ROM hacks.
// Magic: "EBP1" (4 bytes)
// Structure:
// - Header: Magic (4B), ExpSize (4B), Expanded banks flag (1B), Reserved (7B)
// - Records:
//   - Bank Address (3B / 4B)
//   - Length (2B)
//   - Data (Length bytes)
// - Supports SNES HiROM bank expansion: expanding 24 Mbit (3 MB) EarthBound to 32 Mbit (4 MB) or 48 Mbit (6 MB).
// - PK Hack table remapping and expanded text/sprite banks.

const (
	MagicEBP = "EBP1"
)

type EBPRecord struct {
	Offset uint32
	Data   []byte
}

type PatcherEBP struct{}

func NewEBP() *PatcherEBP {
	return &PatcherEBP{}
}

func (p *PatcherEBP) Format() patcher.Format {
	return patcher.FormatEBP
}

func SniffEBP(data []byte) bool {
	return len(data) >= 4 && string(data[:4]) == MagicEBP
}

func (p *PatcherEBP) Info(patchData []byte) (*patcher.PatchInfo, error) {
	if !SniffEBP(patchData) {
		return nil, &patcher.InvalidPatchError{Reason: "missing EBP1 magic header"}
	}
	r := bytes.NewReader(patchData[4:])
	var expSize uint32
	if err := binary.Read(r, binary.LittleEndian, &expSize); err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "failed reading expansion size"}
	}
	var flags byte
	if err := binary.Read(r, binary.LittleEndian, &flags); err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "failed reading flags"}
	}

	tgtSize := uint64(expSize)
	if tgtSize == 0 {
		tgtSize = 0x600000 // default 48 Mbit (6 MB)
	}

	return &patcher.PatchInfo{
		Format:      patcher.FormatEBP,
		Description: "EarthBound PK Hack Extended ROM Patch",
		TargetSize:  &tgtSize,
		Extra: map[string]any{
			"expandedSize": expSize,
			"expandedFlag": flags != 0,
		},
	}, nil
}

func (p *PatcherEBP) Apply(source []byte, patchData []byte, opts patcher.ApplyOptions) ([]byte, error) {
	if !SniffEBP(patchData) {
		return nil, &patcher.InvalidPatchError{Reason: "missing EBP1 magic header"}
	}
	r := bytes.NewReader(patchData[4:])
	var expSize uint32
	if err := binary.Read(r, binary.LittleEndian, &expSize); err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "failed reading expansion size"}
	}
	var flags byte
	if err := binary.Read(r, binary.LittleEndian, &flags); err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "failed reading flags"}
	}
	// Skip 7 reserved bytes
	var reserved [7]byte
	if _, err := r.Read(reserved[:]); err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "failed reading reserved bytes"}
	}

	targetLen := expSize
	if targetLen == 0 || int(targetLen) < len(source) {
		targetLen = uint32(len(source))
		if targetLen < 0x300000 { // at least 24 Mbit
			targetLen = 0x300000
		}
	}

	target := make([]byte, targetLen)
	copy(target, source)

	// Read records: [Offset: 4B Little-Endian][Length: 2B Little-Endian][Data: Length bytes]
	for r.Len() > 0 {
		var offset uint32
		if err := binary.Read(r, binary.LittleEndian, &offset); err != nil {
			break
		}
		var length uint16
		if err := binary.Read(r, binary.LittleEndian, &length); err != nil {
			break
		}
		data := make([]byte, length)
		if n, err := r.Read(data); err != nil || n != int(length) {
			return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading EBP record data"}
		}

		if int(offset)+int(length) > len(target) {
			// Grow target if needed
			newTgt := make([]byte, int(offset)+int(length))
			copy(newTgt, target)
			target = newTgt
		}
		copy(target[offset:], data)
	}

	return target, nil
}

func CreateEBP(source, target []byte, opts patcher.CreateOptions) ([]byte, error) {
	buf := new(bytes.Buffer)
	buf.WriteString(MagicEBP)

	binary.Write(buf, binary.LittleEndian, uint32(len(target)))
	expanded := byte(0)
	if len(target) > 0x300000 {
		expanded = 1
	}
	buf.WriteByte(expanded)
	buf.Write(make([]byte, 7)) // Reserved

	maxLen := len(target)
	cursor := 0

	for cursor < maxLen {
		diffStart := cursor
		for diffStart < maxLen {
			var sb byte
			if diffStart < len(source) {
				sb = source[diffStart]
			}
			if target[diffStart] != sb {
				break
			}
			diffStart++
		}
		if diffStart >= maxLen {
			break
		}

		diffEnd := diffStart + 1
		for diffEnd < maxLen && (diffEnd-diffStart) < 0xFFFF {
			var sb byte
			if diffEnd < len(source) {
				sb = source[diffEnd]
			}
			if target[diffEnd] == sb {
				break
			}
			diffEnd++
		}

		data := target[diffStart:diffEnd]
		binary.Write(buf, binary.LittleEndian, uint32(diffStart))
		binary.Write(buf, binary.LittleEndian, uint16(len(data)))
		buf.Write(data)

		cursor = diffEnd
	}

	return buf.Bytes(), nil
}
