package bps

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/peplow/rompatch/internal/checksum"
	"github.com/peplow/rompatch/pkg/patcher"
)

const (
	Magic = "BPS1"

	ActionSourceRead = 0
	ActionTargetRead = 1
	ActionSourceCopy = 2
	ActionTargetCopy = 3
)

// ReadVLI decodes Byuu's variable-length integer.
func ReadVLI(r io.ByteReader) (uint64, error) {
	var data uint64 = 0
	var shift uint64 = 1
	for {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		data += uint64(b&0x7F) * shift
		if (b & 0x80) != 0 {
			break
		}
		shift <<= 7
		data += shift
	}
	return data, nil
}

// WriteVLI encodes a uint64 into Byuu's variable-length integer format.
func WriteVLI(w io.ByteWriter, data uint64) error {
	for {
		b := byte(data & 0x7F)
		data >>= 7
		if data == 0 {
			return w.WriteByte(b | 0x80)
		}
		if err := w.WriteByte(b); err != nil {
			return err
		}
		data--
	}
}

// Patch represents parsed BPS metadata.
type Patch struct {
	SourceSize     uint64
	TargetSize     uint64
	Metadata       string
	SourceChecksum uint32
	TargetChecksum uint32
	PatchChecksum  uint32
}

type Patcher struct{}

func New() *Patcher {
	return &Patcher{}
}

func (p *Patcher) Format() patcher.Format {
	return patcher.FormatBPS
}

func ParseHeader(patchData []byte) (*Patch, error) {
	if len(patchData) < 16 {
		return nil, &patcher.InvalidPatchError{Reason: "patch data too short"}
	}
	if string(patchData[:4]) != Magic {
		return nil, &patcher.InvalidPatchError{Reason: "missing BPS1 magic header"}
	}

	// Verify patch checksum
	trailerOffset := len(patchData) - 12
	expectedPatchCRC := binary.LittleEndian.Uint32(patchData[len(patchData)-4:])
	actualPatchCRC := checksum.CRC32IEEE(patchData[:len(patchData)-4])
	if expectedPatchCRC != actualPatchCRC {
		return nil, &patcher.InvalidPatchError{
			Reason: fmt.Sprintf("corrupt patch CRC32: expected 0x%08X, got 0x%08X", expectedPatchCRC, actualPatchCRC),
		}
	}

	r := bytes.NewReader(patchData[4:trailerOffset])

	srcSize, err := ReadVLI(r)
	if err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "unable to read source size"}
	}
	tgtSize, err := ReadVLI(r)
	if err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "unable to read target size"}
	}
	metaLen, err := ReadVLI(r)
	if err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "unable to read metadata length"}
	}

	var meta string
	if metaLen > 0 {
		metaBytes := make([]byte, metaLen)
		if _, err := io.ReadFull(r, metaBytes); err != nil {
			return nil, &patcher.InvalidPatchError{Reason: "unable to read metadata"}
		}
		meta = string(metaBytes)
	}

	srcCRC := binary.LittleEndian.Uint32(patchData[trailerOffset : trailerOffset+4])
	tgtCRC := binary.LittleEndian.Uint32(patchData[trailerOffset+4 : trailerOffset+8])

	return &Patch{
		SourceSize:     srcSize,
		TargetSize:     tgtSize,
		Metadata:       meta,
		SourceChecksum: srcCRC,
		TargetChecksum: tgtCRC,
		PatchChecksum:  expectedPatchCRC,
	}, nil
}

func (p *Patcher) Info(patchData []byte) (*patcher.PatchInfo, error) {
	patch, err := ParseHeader(patchData)
	if err != nil {
		return nil, err
	}

	return &patcher.PatchInfo{
		Format:      patcher.FormatBPS,
		SourceSize:  &patch.SourceSize,
		TargetSize:  &patch.TargetSize,
		SourceCRC32: &patch.SourceChecksum,
		TargetCRC32: &patch.TargetChecksum,
		PatchCRC32:  &patch.PatchChecksum,
		Metadata:    patch.Metadata,
	}, nil
}

func (p *Patcher) Apply(source []byte, patchData []byte, opts patcher.ApplyOptions) ([]byte, error) {
	patch, err := ParseHeader(patchData)
	if err != nil {
		return nil, err
	}

	// Verify source checksum
	actualSrcCRC := checksum.CRC32IEEE(source)
	if actualSrcCRC != patch.SourceChecksum && !opts.Force {
		return nil, &patcher.ChecksumMismatchError{
			Type:     "source",
			Expected: patch.SourceChecksum,
			Actual:   actualSrcCRC,
		}
	}

	if uint64(len(source)) != patch.SourceSize && !opts.Force {
		return nil, &patcher.ChecksumMismatchError{
			Type:     "source size",
			Expected: uint32(patch.SourceSize),
			Actual:   uint32(len(source)),
		}
	}

	trailerOffset := len(patchData) - 12
	r := bytes.NewReader(patchData[4:trailerOffset])

	// Skip sourceSize, targetSize, metaLen, metadata
	if _, err := ReadVLI(r); err != nil {
		return nil, err
	}
	if _, err := ReadVLI(r); err != nil {
		return nil, err
	}
	metaLen, err := ReadVLI(r)
	if err != nil {
		return nil, err
	}
	if metaLen > 0 {
		if _, err := r.Seek(int64(metaLen), io.SeekCurrent); err != nil {
			return nil, err
		}
	}

	target := make([]byte, patch.TargetSize)
	var targetOffset int64 = 0
	var sourceOffset int64 = 0
	var targetCopyOffset int64 = 0

	for targetOffset < int64(patch.TargetSize) {
		data, err := ReadVLI(r)
		if err != nil {
			return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("unexpected EOF at target offset %d", targetOffset)}
		}

		action := data & 3
		length := int64((data >> 2) + 1)

		if targetOffset+length > int64(patch.TargetSize) {
			return nil, &patcher.InvalidPatchError{Reason: "action exceeds target size"}
		}

		switch action {
		case ActionSourceRead:
			if targetOffset+length > int64(len(source)) {
				return nil, &patcher.InvalidPatchError{Reason: "SourceRead exceeds source size"}
			}
			copy(target[targetOffset:targetOffset+length], source[targetOffset:targetOffset+length])
			targetOffset += length

		case ActionTargetRead:
			if _, err := io.ReadFull(r, target[targetOffset:targetOffset+length]); err != nil {
				return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading TargetRead bytes"}
			}
			targetOffset += length

		case ActionSourceCopy:
			v, err := ReadVLI(r)
			if err != nil {
				return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading SourceCopy offset"}
			}
			delta := int64(v >> 1)
			if (v & 1) != 0 {
				delta = -delta
			}
			sourceOffset += delta
			if sourceOffset < 0 || sourceOffset+length > int64(len(source)) {
				return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("SourceCopy out of bounds: offset %d, len %d", sourceOffset, length)}
			}
			copy(target[targetOffset:targetOffset+length], source[sourceOffset:sourceOffset+length])
			sourceOffset += length
			targetOffset += length

		case ActionTargetCopy:
			v, err := ReadVLI(r)
			if err != nil {
				return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading TargetCopy offset"}
			}
			delta := int64(v >> 1)
			if (v & 1) != 0 {
				delta = -delta
			}
			targetCopyOffset += delta
			if targetCopyOffset < 0 || targetCopyOffset+length > targetOffset+length {
				return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("TargetCopy out of bounds: offset %d, len %d", targetCopyOffset, length)}
			}
			// Byte-by-byte copy to handle overlapping/RLE repetition
			for i := int64(0); i < length; i++ {
				target[targetOffset+i] = target[targetCopyOffset+i]
			}
			targetCopyOffset += length
			targetOffset += length
		}
	}

	actualTargetCRC := checksum.CRC32IEEE(target)
	if actualTargetCRC != patch.TargetChecksum && !opts.Force {
		return nil, &patcher.ChecksumMismatchError{
			Type:     "target",
			Expected: patch.TargetChecksum,
			Actual:   actualTargetCRC,
		}
	}

	return target, nil
}

// Create generates a BPS patch from source and target buffers.
func Create(source, target []byte, opts patcher.CreateOptions) ([]byte, error) {
	buf := new(bytes.Buffer)
	buf.WriteString(Magic)

	if err := WriteVLI(buf, uint64(len(source))); err != nil {
		return nil, err
	}
	if err := WriteVLI(buf, uint64(len(target))); err != nil {
		return nil, err
	}
	if err := WriteVLI(buf, uint64(len(opts.Description))); err != nil {
		return nil, err
	}
	if len(opts.Description) > 0 {
		buf.WriteString(opts.Description)
	}

	// Use difference engine
	sourceSize := len(source)
	targetSize := len(target)

	// Build 2-byte prefix index tree for fast source and target matching
	type Node struct {
		offset int
		next   *Node
	}
	sourceTree := make([]*Node, 65536)
	targetTree := make([]*Node, 65536)

	for offset := 0; offset < sourceSize; offset++ {
		sym := int(source[offset])
		if offset < sourceSize-1 {
			sym |= int(source[offset+1]) << 8
		}
		sourceTree[sym] = &Node{offset: offset, next: sourceTree[sym]}
	}

	sourceRelativeOffset := 0
	targetRelativeOffset := 0
	outputOffset := 0
	targetReadLength := 0

	flushTargetRead := func() {
		if targetReadLength > 0 {
			cmd := uint64(ActionTargetRead) | (uint64(targetReadLength-1) << 2)
			_ = WriteVLI(buf, cmd)
			start := outputOffset - targetReadLength
			buf.Write(target[start:outputOffset])
			targetReadLength = 0
		}
	}

	for outputOffset < targetSize {
		maxLength := 0
		maxOffset := 0
		mode := ActionTargetRead

		sym := int(target[outputOffset])
		if outputOffset < targetSize-1 {
			sym |= int(target[outputOffset+1]) << 8
		}

		// Check SourceRead
		{
			length := 0
			off := outputOffset
			for off < sourceSize && off < targetSize && source[off] == target[off] {
				length++
				off++
			}
			if length > maxLength {
				maxLength = length
				mode = ActionSourceRead
			}
		}

		// Check SourceCopy
		{
			node := sourceTree[sym]
			for node != nil {
				length := 0
				x, y := node.offset, outputOffset
				for x < sourceSize && y < targetSize && source[x] == target[y] {
					length++
					x++
					y++
				}
				if length > maxLength {
					maxLength = length
					maxOffset = node.offset
					mode = ActionSourceCopy
				}
				node = node.next
			}
		}

		// Check TargetCopy
		{
			node := targetTree[sym]
			for node != nil {
				length := 0
				x, y := node.offset, outputOffset
				for y < targetSize && target[x] == target[y] {
					length++
					x++
					y++
				}
				if length > maxLength {
					maxLength = length
					maxOffset = node.offset
					mode = ActionTargetCopy
				}
				node = node.next
			}

			// Add current position to target tree
			targetTree[sym] = &Node{offset: outputOffset, next: targetTree[sym]}
		}

		if maxLength < 4 {
			maxLength = 1
			mode = ActionTargetRead
		}

		if mode != ActionTargetRead {
			flushTargetRead()
		}

		switch mode {
		case ActionSourceRead:
			cmd := uint64(ActionSourceRead) | (uint64(maxLength-1) << 2)
			_ = WriteVLI(buf, cmd)

		case ActionTargetRead:
			targetReadLength += maxLength

		case ActionSourceCopy:
			cmd := uint64(ActionSourceCopy) | (uint64(maxLength-1) << 2)
			_ = WriteVLI(buf, cmd)
			rel := maxOffset - sourceRelativeOffset
			sourceRelativeOffset = maxOffset + maxLength
			val := uint64(rel)
			if rel < 0 {
				val = (uint64(-rel) << 1) | 1
			} else {
				val = uint64(rel) << 1
			}
			_ = WriteVLI(buf, val)

		case ActionTargetCopy:
			cmd := uint64(ActionTargetCopy) | (uint64(maxLength-1) << 2)
			_ = WriteVLI(buf, cmd)
			rel := maxOffset - targetRelativeOffset
			targetRelativeOffset = maxOffset + maxLength
			val := uint64(rel)
			if rel < 0 {
				val = (uint64(-rel) << 1) | 1
			} else {
				val = uint64(rel) << 1
			}
			_ = WriteVLI(buf, val)
		}

		outputOffset += maxLength
	}

	flushTargetRead()

	// Append trailer: Source CRC32, Target CRC32, Patch CRC32
	srcCRC := checksum.CRC32IEEE(source)
	tgtCRC := checksum.CRC32IEEE(target)

	trailer := make([]byte, 8)
	binary.LittleEndian.PutUint32(trailer[:4], srcCRC)
	binary.LittleEndian.PutUint32(trailer[4:8], tgtCRC)
	buf.Write(trailer)

	patchCRC := checksum.CRC32IEEE(buf.Bytes())
	crcBuf := make([]byte, 4)
	binary.LittleEndian.PutUint32(crcBuf, patchCRC)
	buf.Write(crcBuf)

	return buf.Bytes(), nil
}
