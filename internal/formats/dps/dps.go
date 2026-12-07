package dps

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/peplow/rompatch/pkg/patcher"
)

const (
	HeaderSize = 198
	Version    = 0x01

	ModeCopyData     = 0x00
	ModeEnclosedData = 0x01
)

type Chunk struct {
	Mode         byte
	TargetOffset uint32
	SourceOffset uint32
	Length       uint32
	Data         []byte
}

type Patch struct {
	Description   string
	Version       byte
	SourceROMSize uint32
	Chunks        []Chunk
}

type Patcher struct{}

func New() *Patcher {
	return &Patcher{}
}

func (p *Patcher) Format() patcher.Format {
	return patcher.FormatDPS
}

// Sniff checks if the patch starts with valid DPS structure (198 bytes, version 1 at byte 193).
func Sniff(data []byte) bool {
	if len(data) < HeaderSize {
		return false
	}
	return data[193] == Version
}

func Parse(patchData []byte) (*Patch, error) {
	if len(patchData) < HeaderSize {
		return nil, &patcher.InvalidPatchError{Reason: "DPS patch smaller than 198-byte header"}
	}

	if patchData[193] != Version {
		return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("unsupported DPS version: %d", patchData[193])}
	}

	desc := strings.TrimRight(string(patchData[:192]), "\x00 ")
	romSize := binary.LittleEndian.Uint32(patchData[194:198])

	patch := &Patch{
		Description:   desc,
		Version:       patchData[193],
		SourceROMSize: romSize,
		Chunks:        make([]Chunk, 0),
	}

	r := bytes.NewReader(patchData[HeaderSize:])
	for r.Len() > 0 {
		var head [5]byte
		if _, err := io.ReadFull(r, head[:]); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("unexpected EOF reading chunk header: %v", err)}
		}

		mode := head[0]
		targetOffset := binary.LittleEndian.Uint32(head[1:5])

		chunk := Chunk{
			Mode:         mode,
			TargetOffset: targetOffset,
		}

		switch mode {
		case ModeCopyData:
			var copyInfo [8]byte
			if _, err := io.ReadFull(r, copyInfo[:]); err != nil {
				return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("unexpected EOF reading copy data block: %v", err)}
			}
			chunk.SourceOffset = binary.LittleEndian.Uint32(copyInfo[0:4])
			chunk.Length = binary.LittleEndian.Uint32(copyInfo[4:8])

		case ModeEnclosedData:
			var lenBuf [4]byte
			if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
				return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("unexpected EOF reading enclosed data length: %v", err)}
			}
			chunk.Length = binary.LittleEndian.Uint32(lenBuf[:])
			chunk.Data = make([]byte, chunk.Length)
			if _, err := io.ReadFull(r, chunk.Data); err != nil {
				return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("unexpected EOF reading enclosed payload: %v", err)}
			}

		default:
			return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("unknown DPS chunk mode: 0x%02X", mode)}
		}

		patch.Chunks = append(patch.Chunks, chunk)
	}

	return patch, nil
}

func (p *Patcher) Info(patchData []byte) (*patcher.PatchInfo, error) {
	patch, err := Parse(patchData)
	if err != nil {
		return nil, err
	}

	srcSize := uint64(patch.SourceROMSize)
	var maxTarget uint64 = 0
	for _, ch := range patch.Chunks {
		end := uint64(ch.TargetOffset) + uint64(ch.Length)
		if end > maxTarget {
			maxTarget = end
		}
	}

	extra := map[string]any{
		"version":     patch.Version,
		"chunksCount": len(patch.Chunks),
	}

	return &patcher.PatchInfo{
		Format:      patcher.FormatDPS,
		Description: patch.Description,
		SourceSize:  &srcSize,
		TargetSize:  &maxTarget,
		Extra:       extra,
	}, nil
}

func (p *Patcher) Apply(source []byte, patchData []byte, opts patcher.ApplyOptions) ([]byte, error) {
	patch, err := Parse(patchData)
	if err != nil {
		return nil, err
	}

	if !opts.Force && uint64(len(source)) != uint64(patch.SourceROMSize) {
		return nil, &patcher.ChecksumMismatchError{
			Type: fmt.Sprintf("DPS expected source size %d, got %d", patch.SourceROMSize, len(source)),
		}
	}

	var targetLen uint64 = uint64(len(source))
	for _, ch := range patch.Chunks {
		end := uint64(ch.TargetOffset) + uint64(ch.Length)
		if end > targetLen {
			targetLen = end
		}
	}

	target := make([]byte, targetLen)
	copy(target, source)

	for _, ch := range patch.Chunks {
		switch ch.Mode {
		case ModeCopyData:
			srcStart := int(ch.SourceOffset)
			srcEnd := srcStart + int(ch.Length)
			tgtStart := int(ch.TargetOffset)

			if srcStart < len(source) {
				actualSrcEnd := srcEnd
				if actualSrcEnd > len(source) {
					actualSrcEnd = len(source)
				}
				actualLen := actualSrcEnd - srcStart
				copy(target[tgtStart:tgtStart+actualLen], source[srcStart:actualSrcEnd])
			}

		case ModeEnclosedData:
			tgtStart := int(ch.TargetOffset)
			tgtEnd := tgtStart + int(ch.Length)
			if tgtEnd <= len(target) {
				copy(target[tgtStart:tgtEnd], ch.Data)
			}
		}
	}

	return target, nil
}

// Create generates a DPS patch from difference between source and target.
func Create(source, target []byte, opts patcher.CreateOptions) ([]byte, error) {
	buf := new(bytes.Buffer)

	// 1. Header (198 bytes)
	descBytes := make([]byte, 192)
	copy(descBytes, opts.Description)
	buf.Write(descBytes)

	buf.WriteByte(0x00)    // index 192
	buf.WriteByte(Version) // index 193: version 1

	var srcSizeBuf [4]byte
	binary.LittleEndian.PutUint32(srcSizeBuf[:], uint32(len(source)))
	buf.Write(srcSizeBuf[:]) // index 194..197

	// 2. Chunks: find difference blocks between source and target
	maxLen := len(source)
	if len(target) > maxLen {
		maxLen = len(target)
	}

	var cursor uint32
	for cursor < uint32(len(target)) {
		// If matches source, advance cursor
		if cursor < uint32(len(source)) && source[cursor] == target[cursor] {
			cursor++
			continue
		}

		diffStart := cursor
		for cursor < uint32(len(target)) && (cursor >= uint32(len(source)) || source[cursor] != target[cursor]) {
			cursor++
		}
		diffEnd := cursor
		length := diffEnd - diffStart

		// Write ENCLOSED_DATA chunk
		buf.WriteByte(ModeEnclosedData)
		var offBuf [4]byte
		binary.LittleEndian.PutUint32(offBuf[:], diffStart)
		buf.Write(offBuf[:])

		var lenBuf [4]byte
		binary.LittleEndian.PutUint32(lenBuf[:], length)
		buf.Write(lenBuf[:])

		buf.Write(target[diffStart:diffEnd])
	}

	return buf.Bytes(), nil
}
