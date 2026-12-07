package xps

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"strings"

	"github.com/peplow/rompatch/pkg/patcher"
)

const (
	MagicXPS1 = "XPS1"
	MagicXP10 = "XP10"
	MagicXP11 = "XP11"

	FlagSourceHeader = 1 << 0 // Bit 0: Source expects 512-byte copier header
	FlagTargetHeader = 1 << 1 // Bit 1: Target expects 512-byte copier header
	FlagConsoleSNES  = 1 << 2 // Bit 2: Target is SNES
	FlagConsoleGen   = 1 << 3 // Bit 3: Target is Genesis

	CopierHeaderSize = 512
)

type Record struct {
	Offset uint32
	Data   []byte
}

type Patch struct {
	Magic           string
	Flags           byte
	SourceHasHeader bool
	TargetHasHeader bool
	SourceCRC32     uint32
	TargetCRC32     uint32
	SourceSize      uint32
	TargetSize      uint32
	Description     string
	Records         []Record
}

type Patcher struct{}

func New() *Patcher {
	return &Patcher{}
}

func (p *Patcher) Format() patcher.Format {
	return patcher.FormatXPS
}

func Sniff(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	m := string(data[:4])
	return m == MagicXPS1 || m == MagicXP10 || m == MagicXP11
}

func Parse(patchData []byte) (*Patch, error) {
	if len(patchData) < 88 {
		return nil, &patcher.InvalidPatchError{Reason: "XPS patch data too short for header"}
	}

	magic := string(patchData[:4])
	if magic != MagicXPS1 && magic != MagicXP10 && magic != MagicXP11 {
		return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("invalid XPS magic: %s", magic)}
	}

	flags := patchData[4]
	srcCRC := binary.BigEndian.Uint32(patchData[8:12])
	tgtCRC := binary.BigEndian.Uint32(patchData[12:16])
	srcSize := binary.BigEndian.Uint32(patchData[16:20])
	tgtSize := binary.BigEndian.Uint32(patchData[20:24])
	desc := strings.TrimRight(string(patchData[24:88]), "\x00 ")

	patch := &Patch{
		Magic:           magic,
		Flags:           flags,
		SourceHasHeader: (flags & FlagSourceHeader) != 0,
		TargetHasHeader: (flags & FlagTargetHeader) != 0,
		SourceCRC32:     srcCRC,
		TargetCRC32:     tgtCRC,
		SourceSize:      srcSize,
		TargetSize:      tgtSize,
		Description:     desc,
		Records:         make([]Record, 0),
	}

	r := bytes.NewReader(patchData[88:])
	for r.Len() > 0 {
		var offBuf [4]byte
		if _, err := io.ReadFull(r, offBuf[:]); err != nil {
			if err == io.EOF {
				break
			}
			return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("error reading record offset: %v", err)}
		}
		offset := binary.BigEndian.Uint32(offBuf[:])

		var lenBuf [2]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("error reading record length: %v", err)}
		}
		length := binary.BigEndian.Uint16(lenBuf[:])

		data := make([]byte, length)
		if _, err := io.ReadFull(r, data); err != nil {
			return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("error reading record payload: %v", err)}
		}

		patch.Records = append(patch.Records, Record{
			Offset: offset,
			Data:   data,
		})
	}

	return patch, nil
}

func (p *Patcher) Info(patchData []byte) (*patcher.PatchInfo, error) {
	patch, err := Parse(patchData)
	if err != nil {
		return nil, err
	}

	srcSize := uint64(patch.SourceSize)
	tgtSize := uint64(patch.TargetSize)

	extra := map[string]any{
		"sourceHasCopierHeader": patch.SourceHasHeader,
		"targetHasCopierHeader": patch.TargetHasHeader,
		"recordsCount":          len(patch.Records),
	}

	return &patcher.PatchInfo{
		Format:      patcher.FormatXPS,
		Description: patch.Description,
		SourceSize:  &srcSize,
		TargetSize:  &tgtSize,
		SourceCRC32: &patch.SourceCRC32,
		TargetCRC32: &patch.TargetCRC32,
		Extra:       extra,
	}, nil
}

func (p *Patcher) Apply(source []byte, patchData []byte, opts patcher.ApplyOptions) ([]byte, error) {
	patch, err := Parse(patchData)
	if err != nil {
		return nil, err
	}

	cleanSource := source
	if len(source)%1024 == CopierHeaderSize {
		cleanSource = source[CopierHeaderSize:]
	}

	// Verify source CRC32 against clean ROM if provided
	if !opts.Force && patch.SourceCRC32 != 0 {
		actualCRC := crc32.ChecksumIEEE(cleanSource)
		if actualCRC != patch.SourceCRC32 {
			return nil, &patcher.ChecksumMismatchError{
				Type:     "source",
				Expected: patch.SourceCRC32,
				Actual:   actualCRC,
			}
		}
	}

	targetLen := uint64(len(cleanSource))
	if uint64(patch.TargetSize) > targetLen {
		targetLen = uint64(patch.TargetSize)
	}
	for _, rec := range patch.Records {
		end := uint64(rec.Offset) + uint64(len(rec.Data))
		if end > targetLen {
			targetLen = end
		}
	}

	target := make([]byte, targetLen)
	copy(target, cleanSource)

	for _, rec := range patch.Records {
		start := rec.Offset
		end := start + uint32(len(rec.Data))
		if int(end) <= len(target) {
			copy(target[start:end], rec.Data)
		}
	}

	// Validate target CRC32 on clean target
	if !opts.Force && patch.TargetCRC32 != 0 {
		actualCRC := crc32.ChecksumIEEE(target)
		if actualCRC != patch.TargetCRC32 {
			return nil, &patcher.ChecksumMismatchError{
				Type:     "target",
				Expected: patch.TargetCRC32,
				Actual:   actualCRC,
			}
		}
	}

	// If patch dictates target expects copier header, prepend 512-byte header
	if patch.TargetHasHeader {
		header := make([]byte, CopierHeaderSize)
		target = append(header, target...)
	}

	return target, nil
}

// Create generates an XPS patch from source and target buffers, detecting copier header states.
func Create(source, target []byte, opts patcher.CreateOptions) ([]byte, error) {
	buf := new(bytes.Buffer)
	buf.WriteString(MagicXPS1)

	var flags byte
	cleanSource := source
	if len(source)%1024 == CopierHeaderSize {
		flags |= FlagSourceHeader
		cleanSource = source[CopierHeaderSize:]
	}

	cleanTarget := target
	if len(target)%1024 == CopierHeaderSize {
		flags |= FlagTargetHeader
		cleanTarget = target[CopierHeaderSize:]
	}
	buf.WriteByte(flags)

	buf.WriteByte(0x01)     // version
	buf.Write([]byte{0, 0}) // reserved

	srcCRC := crc32.ChecksumIEEE(cleanSource)
	tgtCRC := crc32.ChecksumIEEE(cleanTarget)

	var crcBuf [4]byte
	binary.BigEndian.PutUint32(crcBuf[:], srcCRC)
	buf.Write(crcBuf[:])

	binary.BigEndian.PutUint32(crcBuf[:], tgtCRC)
	buf.Write(crcBuf[:])

	var sizeBuf [4]byte
	binary.BigEndian.PutUint32(sizeBuf[:], uint32(len(cleanSource)))
	buf.Write(sizeBuf[:])

	binary.BigEndian.PutUint32(sizeBuf[:], uint32(len(cleanTarget)))
	buf.Write(sizeBuf[:])

	descBytes := make([]byte, 64)
	copy(descBytes, opts.Description)
	buf.Write(descBytes)

	// Records: diff cleanSource against cleanTarget
	var cursor uint32
	tgtLen := uint32(len(cleanTarget))
	srcLen := uint32(len(cleanSource))

	for cursor < tgtLen {
		if cursor < srcLen && cleanSource[cursor] == cleanTarget[cursor] {
			cursor++
			continue
		}

		diffStart := cursor
		for cursor < tgtLen && (cursor >= srcLen || cleanSource[cursor] != cleanTarget[cursor]) {
			cursor++
			if cursor-diffStart >= 65535 {
				break
			}
		}
		diffEnd := cursor
		diffLen := uint16(diffEnd - diffStart)
		if diffLen == 0 {
			break
		}

		var offBuf [4]byte
		binary.BigEndian.PutUint32(offBuf[:], diffStart)
		buf.Write(offBuf[:])

		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], diffLen)
		buf.Write(lenBuf[:])

		buf.Write(cleanTarget[diffStart:diffEnd])
	}

	return buf.Bytes(), nil
}
