package gdiff

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/peplow/rompatch/pkg/patcher"
)

var (
	Magic = []byte{0xD1, 0xFF, 0xD1, 0xFF, 0x04}
)

type Patcher struct{}

func New() *Patcher {
	return &Patcher{}
}

func (p *Patcher) Format() patcher.Format {
	return patcher.FormatGDiff
}

func Sniff(data []byte) bool {
	return len(data) >= 5 && bytes.Equal(data[:5], Magic)
}

func (p *Patcher) Info(patchData []byte) (*patcher.PatchInfo, error) {
	if !Sniff(patchData) {
		return nil, &patcher.InvalidPatchError{Reason: "invalid GDIFF header"}
	}

	// Scan through commands to determine total target length
	r := bytes.NewReader(patchData[5:])
	var targetSize uint64
	var dataCmds, copyCmds int

	for {
		opcode, err := r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("error reading GDIFF opcode: %v", err)}
		}

		if opcode == 0 {
			break
		}

		switch {
		case opcode >= 1 && opcode <= 246:
			len := uint64(opcode)
			targetSize += len
			dataCmds++
			if _, err := r.Seek(int64(len), io.SeekCurrent); err != nil {
				return nil, err
			}
		case opcode == 247:
			var l uint16
			if err := binary.Read(r, binary.BigEndian, &l); err != nil {
				return nil, err
			}
			targetSize += uint64(l)
			dataCmds++
			if _, err := r.Seek(int64(l), io.SeekCurrent); err != nil {
				return nil, err
			}
		case opcode == 248:
			var l int32
			if err := binary.Read(r, binary.BigEndian, &l); err != nil {
				return nil, err
			}
			if l < 0 {
				return nil, &patcher.InvalidPatchError{Reason: "negative GDIFF data length"}
			}
			targetSize += uint64(l)
			dataCmds++
			if _, err := r.Seek(int64(l), io.SeekCurrent); err != nil {
				return nil, err
			}
		case opcode == 249:
			var off uint16
			var l uint8
			_ = binary.Read(r, binary.BigEndian, &off)
			_ = binary.Read(r, binary.BigEndian, &l)
			targetSize += uint64(l)
			copyCmds++
		case opcode == 250:
			var off uint16
			var l uint16
			_ = binary.Read(r, binary.BigEndian, &off)
			_ = binary.Read(r, binary.BigEndian, &l)
			targetSize += uint64(l)
			copyCmds++
		case opcode == 251:
			var off uint16
			var l int32
			_ = binary.Read(r, binary.BigEndian, &off)
			_ = binary.Read(r, binary.BigEndian, &l)
			targetSize += uint64(l)
			copyCmds++
		case opcode == 252:
			var off int32
			var l uint8
			_ = binary.Read(r, binary.BigEndian, &off)
			_ = binary.Read(r, binary.BigEndian, &l)
			targetSize += uint64(l)
			copyCmds++
		case opcode == 253:
			var off int32
			var l uint16
			_ = binary.Read(r, binary.BigEndian, &off)
			_ = binary.Read(r, binary.BigEndian, &l)
			targetSize += uint64(l)
			copyCmds++
		case opcode == 254:
			var off int32
			var l int32
			_ = binary.Read(r, binary.BigEndian, &off)
			_ = binary.Read(r, binary.BigEndian, &l)
			targetSize += uint64(l)
			copyCmds++
		case opcode == 255:
			var off int64
			var l int32
			_ = binary.Read(r, binary.BigEndian, &off)
			_ = binary.Read(r, binary.BigEndian, &l)
			targetSize += uint64(l)
			copyCmds++
		}
	}

	extra := map[string]any{
		"dataCommands": dataCmds,
		"copyCommands": copyCmds,
	}

	return &patcher.PatchInfo{
		Format:      patcher.FormatGDiff,
		Description: "W3C Generic Diff Format",
		TargetSize:  &targetSize,
		Extra:       extra,
	}, nil
}

func (p *Patcher) Apply(source []byte, patchData []byte, opts patcher.ApplyOptions) ([]byte, error) {
	if !Sniff(patchData) {
		return nil, &patcher.InvalidPatchError{Reason: "invalid GDIFF header"}
	}

	r := bytes.NewReader(patchData[5:])
	out := new(bytes.Buffer)

	for {
		opcode, err := r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("error reading opcode: %v", err)}
		}

		if opcode == 0 {
			break
		}

		switch {
		case opcode >= 1 && opcode <= 246:
			data := make([]byte, opcode)
			if _, err := io.ReadFull(r, data); err != nil {
				return nil, err
			}
			out.Write(data)

		case opcode == 247:
			var l uint16
			if err := binary.Read(r, binary.BigEndian, &l); err != nil {
				return nil, err
			}
			data := make([]byte, l)
			if _, err := io.ReadFull(r, data); err != nil {
				return nil, err
			}
			out.Write(data)

		case opcode == 248:
			var l int32
			if err := binary.Read(r, binary.BigEndian, &l); err != nil {
				return nil, err
			}
			if l < 0 {
				return nil, &patcher.InvalidPatchError{Reason: "negative data length in GDIFF opcode 248"}
			}
			data := make([]byte, l)
			if _, err := io.ReadFull(r, data); err != nil {
				return nil, err
			}
			out.Write(data)

		default:
			// Copy opcodes 249..255
			var offset uint64
			var length uint64

			switch opcode {
			case 249:
				var off uint16
				var l uint8
				_ = binary.Read(r, binary.BigEndian, &off)
				_ = binary.Read(r, binary.BigEndian, &l)
				offset, length = uint64(off), uint64(l)
			case 250:
				var off uint16
				var l uint16
				_ = binary.Read(r, binary.BigEndian, &off)
				_ = binary.Read(r, binary.BigEndian, &l)
				offset, length = uint64(off), uint64(l)
			case 251:
				var off uint16
				var l int32
				_ = binary.Read(r, binary.BigEndian, &off)
				_ = binary.Read(r, binary.BigEndian, &l)
				offset, length = uint64(off), uint64(l)
			case 252:
				var off int32
				var l uint8
				_ = binary.Read(r, binary.BigEndian, &off)
				_ = binary.Read(r, binary.BigEndian, &l)
				offset, length = uint64(off), uint64(l)
			case 253:
				var off int32
				var l uint16
				_ = binary.Read(r, binary.BigEndian, &off)
				_ = binary.Read(r, binary.BigEndian, &l)
				offset, length = uint64(off), uint64(l)
			case 254:
				var off int32
				var l int32
				_ = binary.Read(r, binary.BigEndian, &off)
				_ = binary.Read(r, binary.BigEndian, &l)
				offset, length = uint64(off), uint64(l)
			case 255:
				var off int64
				var l int32
				_ = binary.Read(r, binary.BigEndian, &off)
				_ = binary.Read(r, binary.BigEndian, &l)
				offset, length = uint64(off), uint64(l)
			}

			if offset+length > uint64(len(source)) {
				return nil, &patcher.InvalidPatchError{
					Reason: fmt.Sprintf("GDIFF copy out of range (offset %d, length %d, source size %d)", offset, length, len(source)),
				}
			}
			out.Write(source[offset : offset+length])
		}
	}

	return out.Bytes(), nil
}

// Create generates a standard W3C GDIFF patch from source and target.
func Create(source, target []byte, opts patcher.CreateOptions) ([]byte, error) {
	buf := new(bytes.Buffer)
	buf.Write(Magic)

	var cursor uint64
	tgtLen := uint64(len(target))
	srcLen := uint64(len(source))

	for cursor < tgtLen {
		// Look for matches in source starting at cursor
		if cursor < srcLen && source[cursor] == target[cursor] {
			matchStart := cursor
			for cursor < tgtLen && cursor < srcLen && source[cursor] == target[cursor] {
				cursor++
			}
			matchLen := cursor - matchStart

			// Output COPY command
			if matchStart <= 0xFFFF && matchLen <= 0xFF {
				buf.WriteByte(249)
				_ = binary.Write(buf, binary.BigEndian, uint16(matchStart))
				buf.WriteByte(byte(matchLen))
			} else if matchStart <= 0xFFFF && matchLen <= 0xFFFF {
				buf.WriteByte(250)
				_ = binary.Write(buf, binary.BigEndian, uint16(matchStart))
				_ = binary.Write(buf, binary.BigEndian, uint16(matchLen))
			} else if matchStart <= 0x7FFFFFFF && matchLen <= 0xFFFF {
				buf.WriteByte(253)
				_ = binary.Write(buf, binary.BigEndian, int32(matchStart))
				_ = binary.Write(buf, binary.BigEndian, uint16(matchLen))
			} else {
				buf.WriteByte(254)
				_ = binary.Write(buf, binary.BigEndian, int32(matchStart))
				_ = binary.Write(buf, binary.BigEndian, int32(matchLen))
			}
			continue
		}

		// Diff chunk: write as DATA
		diffStart := cursor
		for cursor < tgtLen && (cursor >= srcLen || source[cursor] != target[cursor]) {
			cursor++
			if cursor-diffStart >= 246 {
				break
			}
		}
		diffLen := cursor - diffStart

		buf.WriteByte(byte(diffLen))
		buf.Write(target[diffStart:cursor])
	}

	buf.WriteByte(0) // End of patch
	return buf.Bytes(), nil
}
