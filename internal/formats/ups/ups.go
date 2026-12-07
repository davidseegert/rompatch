package ups

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/peplow/rompatch/internal/checksum"
	"github.com/peplow/rompatch/internal/formats/bps"
	"github.com/peplow/rompatch/pkg/patcher"
)

const (
	Magic = "UPS1"
)

type Patch struct {
	SourceSize     uint64
	TargetSize     uint64
	SourceChecksum uint32
	TargetChecksum uint32
	PatchChecksum  uint32
}

type Patcher struct{}

func New() *Patcher {
	return &Patcher{}
}

func (p *Patcher) Format() patcher.Format {
	return patcher.FormatUPS
}

func ParseHeader(patchData []byte) (*Patch, error) {
	if len(patchData) < 16 {
		return nil, &patcher.InvalidPatchError{Reason: "patch data too short"}
	}
	if string(patchData[:4]) != Magic {
		return nil, &patcher.InvalidPatchError{Reason: "missing UPS1 magic header"}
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

	srcSize, err := bps.ReadVLI(r)
	if err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "unable to read source size"}
	}
	tgtSize, err := bps.ReadVLI(r)
	if err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "unable to read target size"}
	}

	srcCRC := binary.LittleEndian.Uint32(patchData[trailerOffset : trailerOffset+4])
	tgtCRC := binary.LittleEndian.Uint32(patchData[trailerOffset+4 : trailerOffset+8])

	return &Patch{
		SourceSize:     srcSize,
		TargetSize:     tgtSize,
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
		Format:      patcher.FormatUPS,
		SourceSize:  &patch.SourceSize,
		TargetSize:  &patch.TargetSize,
		SourceCRC32: &patch.SourceChecksum,
		TargetCRC32: &patch.TargetChecksum,
		PatchCRC32:  &patch.PatchChecksum,
	}, nil
}

func (p *Patcher) Apply(source []byte, patchData []byte, opts patcher.ApplyOptions) ([]byte, error) {
	patch, err := ParseHeader(patchData)
	if err != nil {
		return nil, err
	}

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

	// Skip sizes already read
	if _, err := bps.ReadVLI(r); err != nil {
		return nil, err
	}
	if _, err := bps.ReadVLI(r); err != nil {
		return nil, err
	}

	target := make([]byte, patch.TargetSize)
	// Initialize target by copying matching portions of source
	copyLimit := len(source)
	if int(patch.TargetSize) < copyLimit {
		copyLimit = int(patch.TargetSize)
	}
	copy(target[:copyLimit], source[:copyLimit])

	targetOffset := 0

	for r.Len() > 0 {
		skip, err := bps.ReadVLI(r)
		if err != nil {
			return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading skip offset"}
		}

		targetOffset += int(skip)

		// Read XOR bytes until 0x00
		for {
			b, err := r.ReadByte()
			if err != nil {
				return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading XOR byte"}
			}

			if b == 0x00 {
				targetOffset++
				break
			}

			srcByte := byte(0)
			if targetOffset < len(source) {
				srcByte = source[targetOffset]
			}

			if targetOffset < len(target) {
				target[targetOffset] = srcByte ^ b
			}
			targetOffset++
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

// Create generates a UPS patch between source and target buffers.
func Create(source, target []byte, opts patcher.CreateOptions) ([]byte, error) {
	buf := new(bytes.Buffer)
	buf.WriteString(Magic)

	if err := bps.WriteVLI(buf, uint64(len(source))); err != nil {
		return nil, err
	}
	if err := bps.WriteVLI(buf, uint64(len(target))); err != nil {
		return nil, err
	}

	maxLen := len(source)
	if len(target) > maxLen {
		maxLen = len(target)
	}

	cursor := 0
	for cursor < maxLen {
		// Find next difference
		diffStart := cursor
		for diffStart < maxLen {
			var sb, tb byte
			if diffStart < len(source) {
				sb = source[diffStart]
			}
			if diffStart < len(target) {
				tb = target[diffStart]
			}
			if sb != tb {
				break
			}
			diffStart++
		}

		if diffStart >= maxLen {
			break
		}

		skip := diffStart - cursor
		if err := bps.WriteVLI(buf, uint64(skip)); err != nil {
			return nil, err
		}

		// Stream XOR differences until match
		p := diffStart
		terminated := false
		for p < maxLen {
			var sb, tb byte
			if p < len(source) {
				sb = source[p]
			}
			if p < len(target) {
				tb = target[p]
			}
			diff := sb ^ tb
			if diff == 0 {
				// 0x00 terminates the hunk and advances targetOffset by 1
				buf.WriteByte(0x00)
				cursor = p + 1
				terminated = true
				break
			}
			buf.WriteByte(diff)
			p++
		}

		if !terminated {
			buf.WriteByte(0x00)
			cursor = maxLen + 1
			break
		}
	}

	// Append trailer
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
