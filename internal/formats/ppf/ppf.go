package ppf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	"github.com/peplow/rompatch/pkg/patcher"
)

const (
	MagicPPF10 = "PPF10"
	MagicPPF20 = "PPF20"
	MagicPPF30 = "PPF30"
	MagicPPF40 = "PPF40"

	FileIDDizMagic = "@BEGIN_FILE_ID.DIZ"
)

type Record struct {
	Offset   uint64
	Data     []byte
	UndoData []byte
}

type Patch struct {
	Version     int
	Description string
	ImageType   byte
	BlockCheck  []byte
	HasUndoData bool
	IsLBA       bool
	Records     []Record
	FileIDDiz   string
}

type Patcher struct{}

func New() *Patcher {
	return &Patcher{}
}

func (p *Patcher) Format() patcher.Format {
	return patcher.FormatPPF
}

func Parse(patchData []byte) (*Patch, error) {
	if len(patchData) < 56 {
		return nil, &patcher.InvalidPatchError{Reason: "patch data too short"}
	}

	magic := string(patchData[:5])
	var version int
	switch magic {
	case MagicPPF10:
		version = 1
	case MagicPPF20:
		version = 2
	case MagicPPF30:
		version = 3
	case MagicPPF40:
		version = 4
	default:
		return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("unsupported PPF magic: %s", magic)}
	}

	patch := &Patch{
		Version: version,
		Records: make([]Record, 0),
	}

	r := bytes.NewReader(patchData[5:])

	// Version 1.0 does not have the extra version byte; 2.0 and 3.0 have 1 byte
	if version >= 2 {
		if _, err := r.ReadByte(); err != nil {
			return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading version byte"}
		}
	}

	descBytes := make([]byte, 50)
	if _, err := io.ReadFull(r, descBytes); err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading description"}
	}
	patch.Description = strings.TrimRight(string(descBytes), " \x00")

	if version >= 3 {
		imgType, err := r.ReadByte()
		if err != nil {
			return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading image type"}
		}
		patch.ImageType = imgType
		if version == 4 && imgType == 2 {
			patch.IsLBA = true
		}

		blockCheckFlag, err := r.ReadByte()
		if err != nil {
			return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading blockcheck flag"}
		}
		undoFlag, err := r.ReadByte()
		if err != nil {
			return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading undo flag"}
		}
		patch.HasUndoData = (undoFlag != 0)

		// Dummy byte
		if _, err := r.ReadByte(); err != nil {
			return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading dummy byte"}
		}

		if blockCheckFlag != 0 {
			patch.BlockCheck = make([]byte, 1024)
			if _, err := io.ReadFull(r, patch.BlockCheck); err != nil {
				return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading block check"}
			}
		}
	} else if version == 2 {
		var inputSize uint32
		if err := binary.Read(r, binary.LittleEndian, &inputSize); err != nil {
			return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading input size"}
		}
		patch.BlockCheck = make([]byte, 1024)
		if _, err := io.ReadFull(r, patch.BlockCheck); err != nil {
			return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading block check"}
		}
	}

	// Read records
	for r.Len() > 0 {
		// Check for FILE_ID.DIZ
		if r.Len() >= len(FileIDDizMagic) {
			peek := make([]byte, len(FileIDDizMagic))
			n, _ := r.Read(peek)
			if string(peek[:n]) == FileIDDizMagic {
				remBytes := make([]byte, r.Len())
				_, _ = r.Read(remBytes)
				diz := string(remBytes)
				if endIdx := strings.Index(diz, "@END_FILE_ID.DIZ"); endIdx != -1 {
					patch.FileIDDiz = diz[:endIdx]
				}
				break
			}
			// Rewind
			_, _ = r.Seek(-int64(n), io.SeekCurrent)
		}

		var offset uint64
		if version >= 3 {
			if err := binary.Read(r, binary.LittleEndian, &offset); err != nil {
				if err == io.EOF {
					break
				}
				return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading offset"}
			}
			if patch.IsLBA {
				offset *= SectorSize
			}
		} else {
			var off32 uint32
			if err := binary.Read(r, binary.LittleEndian, &off32); err != nil {
				if err == io.EOF {
					break
				}
				return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading offset"}
			}
			offset = uint64(off32)
		}

		lenByte, err := r.ReadByte()
		if err != nil {
			return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading record length"}
		}
		length := int(lenByte)

		data := make([]byte, length)
		if _, err := io.ReadFull(r, data); err != nil {
			return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading record data"}
		}

		var undoData []byte
		if patch.HasUndoData {
			undoData = make([]byte, length)
			if _, err := io.ReadFull(r, undoData); err != nil {
				return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading record undo data"}
			}
		}

		patch.Records = append(patch.Records, Record{
			Offset:   offset,
			Data:     data,
			UndoData: undoData,
		})
	}

	return patch, nil
}

func (p *Patcher) Info(patchData []byte) (*patcher.PatchInfo, error) {
	patch, err := Parse(patchData)
	if err != nil {
		return nil, err
	}

	var maxEnd uint64 = 0
	for _, rec := range patch.Records {
		end := rec.Offset + uint64(len(rec.Data))
		if end > maxEnd {
			maxEnd = end
		}
	}

	extra := map[string]any{
		"version":       patch.Version,
		"recordsCount":  len(patch.Records),
		"hasUndoData":   patch.HasUndoData,
		"hasBlockCheck": len(patch.BlockCheck) > 0,
	}
	if patch.FileIDDiz != "" {
		extra["fileIdDiz"] = patch.FileIDDiz
	}

	return &patcher.PatchInfo{
		Format:      patcher.FormatPPF,
		Description: patch.Description,
		TargetSize:  &maxEnd,
		Extra:       extra,
	}, nil
}

func (p *Patcher) Apply(source []byte, patchData []byte, opts patcher.ApplyOptions) ([]byte, error) {
	patch, err := Parse(patchData)
	if err != nil {
		return nil, err
	}

	// Validate blockcheck if present (offset 0x9320 in CD-ROM / PSX images)
	if len(patch.BlockCheck) > 0 && !opts.Force {
		const blockCheckOffset = 0x9320
		if len(source) >= blockCheckOffset+1024 {
			srcBlock := source[blockCheckOffset : blockCheckOffset+1024]
			if !bytes.Equal(srcBlock, patch.BlockCheck) {
				return nil, &patcher.ChecksumMismatchError{
					Type: "blockcheck validation failed at offset 0x9320",
				}
			}
		}
	}

	targetLen := uint64(len(source))
	for _, rec := range patch.Records {
		end := rec.Offset + uint64(len(rec.Data))
		if end > targetLen {
			targetLen = end
		}
	}

	target := make([]byte, targetLen)
	copy(target, source)

	// Check if undoing: if undo data is present, and target currently matches patch.Data for first record
	isUndoing := false
	if patch.HasUndoData && len(patch.Records) > 0 {
		first := patch.Records[0]
		if first.Offset+uint64(len(first.Data)) <= uint64(len(target)) {
			if bytes.Equal(target[first.Offset:first.Offset+uint64(len(first.Data))], first.Data) {
				isUndoing = true
			}
		}
	}

	touchedSectors := make(map[uint64]bool)

	for _, rec := range patch.Records {
		data := rec.Data
		if isUndoing && len(rec.UndoData) > 0 {
			data = rec.UndoData
		}
		copy(target[rec.Offset:rec.Offset+uint64(len(data))], data)

		// Record affected 2352-byte sector indices
		startSec := rec.Offset / SectorSize
		endSec := (rec.Offset + uint64(len(data))) / SectorSize
		for s := startSec; s <= endSec; s++ {
			touchedSectors[s] = true
		}
	}

	// Automatic EDC/ECC recalculation for CD-ROM images (PS1/Saturn Mode 1 / Mode 2)
	if !opts.NoQuirks && len(touchedSectors) > 0 {
		RecalculateModifiedSectors(target, touchedSectors)
	}

	return target, nil
}

// Create generates a PPF v3.0 patch from differences between source and target.
func Create(source, target []byte, opts patcher.CreateOptions) ([]byte, error) {
	buf := new(bytes.Buffer)
	buf.WriteString(MagicPPF30)
	buf.WriteByte(0x02) // version 3.0

	desc := opts.Description
	if len(desc) > 50 {
		desc = desc[:50]
	}
	descBytes := make([]byte, 50)
	copy(descBytes, desc)
	buf.Write(descBytes)

	buf.WriteByte(0x00) // Image type: 0 (BIN)
	buf.WriteByte(0x00) // Block check: 0 (No)
	buf.WriteByte(0x01) // Undo data: 1 (Yes)
	buf.WriteByte(0x00) // Dummy

	maxLen := len(source)
	if len(target) > maxLen {
		maxLen = len(target)
	}

	cursor := 0
	for cursor < maxLen {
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

		diffEnd := diffStart + 1
		for diffEnd < maxLen && (diffEnd-diffStart) < 255 {
			var sb, tb byte
			if diffEnd < len(source) {
				sb = source[diffEnd]
			}
			if diffEnd < len(target) {
				tb = target[diffEnd]
			}
			if sb == tb {
				break
			}
			diffEnd++
		}

		length := byte(diffEnd - diffStart)
		offset := uint64(diffStart)

		var offBuf [8]byte
		binary.LittleEndian.PutUint64(offBuf[:], offset)
		buf.Write(offBuf[:])
		buf.WriteByte(length)

		// New data
		for p := diffStart; p < diffEnd; p++ {
			if p < len(target) {
				buf.WriteByte(target[p])
			} else {
				buf.WriteByte(0x00)
			}
		}

		// Undo data (original data)
		for p := diffStart; p < diffEnd; p++ {
			if p < len(source) {
				buf.WriteByte(source[p])
			} else {
				buf.WriteByte(0x00)
			}
		}

		cursor = diffEnd
	}

	return buf.Bytes(), nil
}
