package rup

import (
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/peplow/rompatch/internal/quirks/n64"
	"github.com/peplow/rompatch/pkg/patcher"
)

const (
	MagicNINJA1 = "NINJA1"
	MagicNINJA2 = "NINJA2"
	HeaderSize  = 0x800

	CmdEnd         = 0x00
	CmdOpenNewFile = 0x01
	CmdXORRecord   = 0x02
)

var RomTypeNames = []string{
	"raw", "nes", "fds", "snes", "n64", "gb", "sms", "mega", "pce", "lynx",
}

type Record struct {
	Offset uint64
	XOR    []byte
}

type FileEntry struct {
	FileName       string
	RomType        byte
	SourceFileSize uint64
	TargetFileSize uint64
	SourceMD5      [16]byte
	TargetMD5      [16]byte
	OverflowMode   byte // 'A' (Append) or 'M' (Minify)
	OverflowData   []byte
	Records        []Record
}

type Patch struct {
	Version     string
	Author      string
	PatchVer    string
	Title       string
	Genre       string
	Language    string
	Date        string
	Web         string
	Description string
	Files       []FileEntry
}

type Patcher struct{}

func New() *Patcher {
	return &Patcher{}
}

func (p *Patcher) Format() patcher.Format {
	return patcher.FormatRUP
}

func readVLV(r io.Reader) (uint64, error) {
	var countBuf [1]byte
	if _, err := io.ReadFull(r, countBuf[:]); err != nil {
		return 0, err
	}
	nBytes := int(countBuf[0])
	if nBytes == 0 {
		return 0, nil
	}
	if nBytes > 8 {
		return 0, fmt.Errorf("invalid VLV length: %d", nBytes)
	}

	buf := make([]byte, nBytes)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, err
	}

	var val uint64
	for i := 0; i < nBytes; i++ {
		val |= uint64(buf[i]) << (i * 8)
	}
	return val, nil
}

func writeVLV(w io.Writer, val uint64) error {
	if val == 0 {
		_, err := w.Write([]byte{0})
		return err
	}

	var bytesNeeded int
	temp := val
	for temp > 0 {
		bytesNeeded++
		temp >>= 8
	}

	buf := make([]byte, 1+bytesNeeded)
	buf[0] = byte(bytesNeeded)
	temp = val
	for i := 0; i < bytesNeeded; i++ {
		buf[1+i] = byte(temp & 0xFF)
		temp >>= 8
	}
	_, err := w.Write(buf)
	return err
}

func readFixedString(r io.Reader, length int) (string, error) {
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", err
	}
	return strings.TrimRight(string(buf), "\x00 "), nil
}

func Parse(patchData []byte) (*Patch, error) {
	if len(patchData) < HeaderSize {
		return nil, &patcher.InvalidPatchError{Reason: "patch file smaller than NINJA header"}
	}

	magic := string(patchData[:6])
	if magic != MagicNINJA1 && magic != MagicNINJA2 {
		return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("invalid NINJA magic: %s", magic)}
	}

	p := &Patch{
		Version: magic,
		Files:   make([]FileEntry, 0),
	}

	r := bytes.NewReader(patchData[6:])
	// Byte 6: textEncoding
	_, err := r.ReadByte()
	if err != nil {
		return nil, err
	}

	p.Author, _ = readFixedString(r, 84)
	p.PatchVer, _ = readFixedString(r, 11)
	p.Title, _ = readFixedString(r, 256)
	p.Genre, _ = readFixedString(r, 48)
	p.Language, _ = readFixedString(r, 48)
	p.Date, _ = readFixedString(r, 8)
	p.Web, _ = readFixedString(r, 512)
	descRaw, _ := readFixedString(r, 1074)
	p.Description = strings.ReplaceAll(descRaw, `\n`, "\n")

	// Seek to data offset 0x800
	payloadReader := bytes.NewReader(patchData[HeaderSize:])
	var curFile *FileEntry

	for {
		cmdByte, err := payloadReader.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("error reading command: %v", err)}
		}

		if cmdByte == CmdEnd {
			if curFile != nil {
				p.Files = append(p.Files, *curFile)
				curFile = nil
			}
			break
		} else if cmdByte == CmdOpenNewFile {
			if curFile != nil {
				p.Files = append(p.Files, *curFile)
			}

			fnLen, err := readVLV(payloadReader)
			if err != nil {
				return nil, err
			}
			fnBytes := make([]byte, fnLen)
			if _, err := io.ReadFull(payloadReader, fnBytes); err != nil {
				return nil, err
			}

			romType, err := payloadReader.ReadByte()
			if err != nil {
				return nil, err
			}

			srcSize, err := readVLV(payloadReader)
			if err != nil {
				return nil, err
			}
			tgtSize, err := readVLV(payloadReader)
			if err != nil {
				return nil, err
			}

			var srcMD5 [16]byte
			if _, err := io.ReadFull(payloadReader, srcMD5[:]); err != nil {
				return nil, err
			}
			var tgtMD5 [16]byte
			if _, err := io.ReadFull(payloadReader, tgtMD5[:]); err != nil {
				return nil, err
			}

			entry := FileEntry{
				FileName:       string(fnBytes),
				RomType:        romType,
				SourceFileSize: srcSize,
				TargetFileSize: tgtSize,
				SourceMD5:      srcMD5,
				TargetMD5:      tgtMD5,
				Records:        make([]Record, 0),
			}

			if srcSize != tgtSize {
				mode, err := payloadReader.ReadByte()
				if err != nil {
					return nil, err
				}
				if mode != 'M' && mode != 'A' {
					return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("invalid overflow mode: %c", mode)}
				}
				entry.OverflowMode = mode

				overflowLen, err := readVLV(payloadReader)
				if err != nil {
					return nil, err
				}
				entry.OverflowData = make([]byte, overflowLen)
				if _, err := io.ReadFull(payloadReader, entry.OverflowData); err != nil {
					return nil, err
				}
			}

			curFile = &entry
		} else if cmdByte == CmdXORRecord {
			if curFile == nil {
				return nil, &patcher.InvalidPatchError{Reason: "XOR record before OPEN_NEW_FILE"}
			}
			offset, err := readVLV(payloadReader)
			if err != nil {
				return nil, err
			}
			xorLen, err := readVLV(payloadReader)
			if err != nil {
				return nil, err
			}
			xorData := make([]byte, xorLen)
			if _, err := io.ReadFull(payloadReader, xorData); err != nil {
				return nil, err
			}

			curFile.Records = append(curFile.Records, Record{
				Offset: offset,
				XOR:    xorData,
			})
		} else {
			return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("unknown RUP command: 0x%02X", cmdByte)}
		}
	}

	if curFile != nil {
		p.Files = append(p.Files, *curFile)
	}

	return p, nil
}

func (p *Patcher) Info(patchData []byte) (*patcher.PatchInfo, error) {
	patch, err := Parse(patchData)
	if err != nil {
		return nil, err
	}

	extra := map[string]any{
		"ninjaVersion": patch.Version,
		"author":       patch.Author,
		"patchVersion": patch.PatchVer,
		"title":        patch.Title,
		"genre":        patch.Genre,
		"language":     patch.Language,
		"date":         patch.Date,
		"web":          patch.Web,
		"filesCount":   len(patch.Files),
	}

	var srcSize, tgtSize *uint64
	var srcMD5Hex, tgtMD5Hex string
	if len(patch.Files) > 0 {
		f0 := patch.Files[0]
		s := f0.SourceFileSize
		t := f0.TargetFileSize
		srcSize = &s
		tgtSize = &t
		srcMD5Hex = hex.EncodeToString(f0.SourceMD5[:])
		tgtMD5Hex = hex.EncodeToString(f0.TargetMD5[:])
		extra["sourceMD5"] = srcMD5Hex
		extra["targetMD5"] = tgtMD5Hex
		romTypeStr := "raw"
		if int(f0.RomType) < len(RomTypeNames) {
			romTypeStr = RomTypeNames[f0.RomType]
		}
		extra["romType"] = romTypeStr
	}

	desc := patch.Title
	if desc == "" {
		desc = patch.Description
	}

	return &patcher.PatchInfo{
		Format:      patcher.FormatRUP,
		Description: desc,
		SourceSize:  srcSize,
		TargetSize:  tgtSize,
		Metadata:    patch.Description,
		Extra:       extra,
	}, nil
}

func (p *Patcher) Apply(source []byte, patchData []byte, opts patcher.ApplyOptions) ([]byte, error) {
	patch, err := Parse(patchData)
	if err != nil {
		return nil, err
	}
	if len(patch.Files) == 0 {
		return nil, &patcher.InvalidPatchError{Reason: "RUP patch contains no file targets"}
	}

	// Source normalization / N64 endian handling
	activeSource := source
	fileIndex := 0
	foundMatch := false

	for idx, f := range patch.Files {
		// Test direct MD5
		srcHash := md5.Sum(activeSource)
		if srcHash == f.SourceMD5 {
			fileIndex = idx
			foundMatch = true
			break
		}

		// If ROM type is N64 (4), attempt N64 endian conversion check
		if f.RomType == 4 && len(source) >= 4 {
			z64Data, _ := n64.ToZ64(source)
			for _, endianFmt := range []n64.EndianFormat{n64.FormatZ64, n64.FormatV64, n64.FormatN64} {
				converted := n64.FromZ64(z64Data, endianFmt)
				cHash := md5.Sum(converted)
				if cHash == f.SourceMD5 {
					activeSource = converted
					fileIndex = idx
					foundMatch = true
					break
				}
			}
			if foundMatch {
				break
			}
		}
	}

	targetEntry := patch.Files[fileIndex]

	if !foundMatch && !opts.Force {
		actualMD5 := md5.Sum(activeSource)
		return nil, &patcher.ChecksumMismatchError{
			Type: fmt.Sprintf("RUP source MD5 (expected %s, got %s)",
				hex.EncodeToString(targetEntry.SourceMD5[:]),
				hex.EncodeToString(actualMD5[:])),
		}
	}

	// Prepare target buffer
	target := make([]byte, targetEntry.TargetFileSize)
	copy(target, activeSource)

	// Apply XOR records
	for _, rec := range targetEntry.Records {
		for j, x := range rec.XOR {
			pos := rec.Offset + uint64(j)
			if pos >= uint64(len(target)) {
				break
			}
			var srcByte byte
			if pos < uint64(len(activeSource)) {
				srcByte = activeSource[pos]
			}
			target[pos] = srcByte ^ x
		}
	}

	// Handle overflow data
	if targetEntry.OverflowMode == 'A' {
		// Append: write overflow bytes (inverted by 0xFF) starting at sourceFileSize
		writeStart := targetEntry.SourceFileSize
		for k, b := range targetEntry.OverflowData {
			pos := writeStart + uint64(k)
			if pos < uint64(len(target)) {
				target[pos] = b ^ 0xFF
			}
		}
	}

	// Verify target MD5
	if !opts.Force {
		tgtHash := md5.Sum(target)
		if tgtHash != targetEntry.TargetMD5 {
			return nil, &patcher.ChecksumMismatchError{
				Type: fmt.Sprintf("RUP target MD5 (expected %s, got %s)",
					hex.EncodeToString(targetEntry.TargetMD5[:]),
					hex.EncodeToString(tgtHash[:])),
			}
		}
	}

	return target, nil
}

// Create generates a NINJA2 / RUP patch comparing source and target.
func Create(source, target []byte, opts patcher.CreateOptions) ([]byte, error) {
	buf := new(bytes.Buffer)

	// 1. Header (0x800 bytes)
	buf.WriteString(MagicNINJA2)
	buf.WriteByte(0x00) // text encoding UTF-8

	// Author (84)
	authorBuf := make([]byte, 84)
	buf.Write(authorBuf)

	// Version (11)
	verBuf := make([]byte, 11)
	copy(verBuf, "1.0")
	buf.Write(verBuf)

	// Title (256)
	title := opts.Description
	if len(title) > 256 {
		title = title[:256]
	}
	titleBuf := make([]byte, 256)
	copy(titleBuf, title)
	buf.Write(titleBuf)

	// Genre (48), Language (48), Date (8), Web (512)
	buf.Write(make([]byte, 48))
	buf.Write(make([]byte, 48))
	buf.Write(make([]byte, 8))
	buf.Write(make([]byte, 512))

	// Description (1074)
	descBuf := make([]byte, 1074)
	copy(descBuf, title)
	buf.Write(descBuf)

	// Ensure header padded to exactly 0x800 (2048) bytes
	if buf.Len() < HeaderSize {
		buf.Write(make([]byte, HeaderSize-buf.Len()))
	}

	// 2. OPEN_NEW_FILE command (0x01)
	buf.WriteByte(CmdOpenNewFile)
	if err := writeVLV(buf, 0); err != nil { // filename len 0
		return nil, err
	}
	var romType byte = 0
	if n64.DetectEndianFormat(source) != n64.FormatUnknown {
		romType = 4
	}
	if opts.Extra != nil {
		if rt, ok := opts.Extra["romType"].(byte); ok {
			romType = rt
		}
	}
	buf.WriteByte(romType)

	srcSize := uint64(len(source))
	tgtSize := uint64(len(target))

	if err := writeVLV(buf, srcSize); err != nil {
		return nil, err
	}
	if err := writeVLV(buf, tgtSize); err != nil {
		return nil, err
	}

	srcMD5 := md5.Sum(source)
	tgtMD5 := md5.Sum(target)
	buf.Write(srcMD5[:])
	buf.Write(tgtMD5[:])

	// Overflow data if file sizes differ
	if srcSize < tgtSize {
		buf.WriteByte('A') // Append
		diffLen := tgtSize - srcSize
		if err := writeVLV(buf, diffLen); err != nil {
			return nil, err
		}
		for i := srcSize; i < tgtSize; i++ {
			buf.WriteByte(target[i] ^ 0xFF)
		}
	} else if srcSize > tgtSize {
		buf.WriteByte('M') // Minify
		diffLen := srcSize - tgtSize
		if err := writeVLV(buf, diffLen); err != nil {
			return nil, err
		}
		for i := tgtSize; i < srcSize; i++ {
			buf.WriteByte(source[i] ^ 0xFF)
		}
	}

	// Scan XOR differences up to min(srcSize, tgtSize)
	compareLen := srcSize
	if tgtSize < compareLen {
		compareLen = tgtSize
	}

	var cursor uint64
	for cursor < compareLen {
		if source[cursor] == target[cursor] {
			cursor++
			continue
		}

		diffStart := cursor
		for cursor < compareLen && source[cursor] != target[cursor] {
			cursor++
		}
		diffEnd := cursor

		xorLen := diffEnd - diffStart
		buf.WriteByte(CmdXORRecord)
		if err := writeVLV(buf, diffStart); err != nil {
			return nil, err
		}
		if err := writeVLV(buf, xorLen); err != nil {
			return nil, err
		}
		for p := diffStart; p < diffEnd; p++ {
			buf.WriteByte(source[p] ^ target[p])
		}
	}

	// 3. END command (0x00)
	buf.WriteByte(CmdEnd)

	return buf.Bytes(), nil
}
