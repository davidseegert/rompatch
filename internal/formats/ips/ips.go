package ips

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"

	"github.com/peplow/rompatch/pkg/patcher"
)

const (
	Magic      = "PATCH"
	EOF        = "EOF"
	MaxROMSize = 0x1000000 // 16 MB limit (24-bit addressing)
	EOFMarker  = 0x454F46
	RLEMinRun  = 8
	MaxRecSize = 0xFFFF
)

type RecordType int

const (
	RecordSimple RecordType = iota
	RecordRLE
)

type Record struct {
	Offset int
	Type   RecordType
	Data   []byte
	Length int
	Byte   byte
}

type Patch struct {
	Records     []Record
	Truncate    *int
	EBPMetadata map[string]any
}

type Patcher struct{}

func New() *Patcher {
	return &Patcher{}
}

func (p *Patcher) Format() patcher.Format {
	return patcher.FormatIPS
}

// Parse parses the raw IPS patch data.
func Parse(patchData []byte) (*Patch, error) {
	if len(patchData) < 8 {
		return nil, &patcher.InvalidPatchError{Reason: "patch data too short"}
	}
	if string(patchData[:5]) != Magic {
		return nil, &patcher.InvalidPatchError{Reason: "missing PATCH magic header"}
	}

	patch := &Patch{
		Records: make([]Record, 0),
	}

	idx := 5
	for idx < len(patchData) {
		if idx+3 > len(patchData) {
			return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading record header"}
		}

		offset := int(patchData[idx])<<16 | int(patchData[idx+1])<<8 | int(patchData[idx+2])
		idx += 3

		if offset == EOFMarker {
			// EOF reached
			rem := len(patchData) - idx
			if rem == 0 {
				break
			}
			if rem == 3 {
				trunc := int(patchData[idx])<<16 | int(patchData[idx+1])<<8 | int(patchData[idx+2])
				patch.Truncate = &trunc
				break
			}
			if patchData[idx] == '{' {
				var meta map[string]any
				if err := json.Unmarshal(patchData[idx:], &meta); err == nil {
					patch.EBPMetadata = meta
				}
				break
			}
			// Extraneous trailing data
			break
		}

		if idx+2 > len(patchData) {
			return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading record size"}
		}

		size := int(binary.BigEndian.Uint16(patchData[idx : idx+2]))
		idx += 2

		if size == 0 {
			// RLE record
			if idx+3 > len(patchData) {
				return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading RLE record"}
			}
			rleLen := int(binary.BigEndian.Uint16(patchData[idx : idx+2]))
			rleByte := patchData[idx+2]
			idx += 3

			if offset+rleLen > MaxROMSize {
				return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("offset 0x%X + RLE length 0x%X exceeds 16MB limit", offset, rleLen)}
			}

			patch.Records = append(patch.Records, Record{
				Offset: offset,
				Type:   RecordRLE,
				Length: rleLen,
				Byte:   rleByte,
			})
		} else {
			// Simple record
			if idx+size > len(patchData) {
				return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading record payload"}
			}
			data := patchData[idx : idx+size]
			idx += size

			if offset+size > MaxROMSize {
				return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("offset 0x%X + size 0x%X exceeds 16MB limit", offset, size)}
			}

			patch.Records = append(patch.Records, Record{
				Offset: offset,
				Type:   RecordSimple,
				Data:   data,
				Length: size,
			})
		}
	}

	return patch, nil
}

func (p *Patcher) Info(patchData []byte) (*patcher.PatchInfo, error) {
	patch, err := Parse(patchData)
	if err != nil {
		return nil, err
	}

	var maxEnd int
	var simpleCount, rleCount int
	for _, rec := range patch.Records {
		if rec.Type == RecordRLE {
			rleCount++
			if rec.Offset+rec.Length > maxEnd {
				maxEnd = rec.Offset + rec.Length
			}
		} else {
			simpleCount++
			if rec.Offset+rec.Length > maxEnd {
				maxEnd = rec.Offset + rec.Length
			}
		}
	}

	var tgtSize uint64 = uint64(maxEnd)
	if patch.Truncate != nil {
		tgtSize = uint64(*patch.Truncate)
	}

	extra := map[string]any{
		"simpleRecords": simpleCount,
		"rleRecords":    rleCount,
		"totalRecords":  len(patch.Records),
	}
	if patch.Truncate != nil {
		extra["truncateSize"] = *patch.Truncate
	}

	var desc string
	if patch.EBPMetadata != nil {
		extra["ebpMetadata"] = patch.EBPMetadata
		if d, ok := patch.EBPMetadata["description"].(string); ok {
			desc = d
		}
	}

	return &patcher.PatchInfo{
		Format:      patcher.FormatIPS,
		Description: desc,
		TargetSize:  &tgtSize,
		Extra:       extra,
	}, nil
}

func (p *Patcher) Apply(source []byte, patchData []byte, opts patcher.ApplyOptions) ([]byte, error) {
	if len(source) > MaxROMSize {
		return nil, &patcher.InvalidPatchError{Reason: "source ROM exceeds 16MB limit"}
	}

	patch, err := Parse(patchData)
	if err != nil {
		return nil, err
	}

	// Calculate target size initially
	targetLen := len(source)
	for _, rec := range patch.Records {
		end := rec.Offset + rec.Length
		if end > targetLen {
			targetLen = end
		}
	}

	if patch.Truncate != nil {
		targetLen = *patch.Truncate
	}

	if targetLen > MaxROMSize {
		return nil, &patcher.InvalidPatchError{Reason: "target ROM exceeds 16MB limit"}
	}

	// Allocate target buffer and copy source
	target := make([]byte, targetLen)
	copy(target, source)

	// Apply records
	for _, rec := range patch.Records {
		if rec.Offset >= len(target) {
			continue
		}
		if rec.Type == RecordRLE {
			end := rec.Offset + rec.Length
			if end > len(target) {
				end = len(target)
			}
			for i := rec.Offset; i < end; i++ {
				target[i] = rec.Byte
			}
		} else {
			end := rec.Offset + len(rec.Data)
			if end > len(target) {
				end = len(target)
			}
			copy(target[rec.Offset:end], rec.Data[:end-rec.Offset])
		}
	}

	return target, nil
}

// Create generates an IPS patch from differences between source and target.
func Create(source, target []byte, opts patcher.CreateOptions) ([]byte, error) {
	if len(source) > MaxROMSize || len(target) > MaxROMSize {
		return nil, fmt.Errorf("source and target must be <= 16MB")
	}

	buf := new(bytes.Buffer)
	buf.WriteString(Magic)

	maxLen := len(target)
	cursor := 0

	for cursor < maxLen {
		// Find next difference
		diffStart := cursor
		for diffStart < maxLen {
			srcByte := byte(0)
			if diffStart < len(source) {
				srcByte = source[diffStart]
			}
			if target[diffStart] != srcByte {
				break
			}
			diffStart++
		}

		if diffStart >= maxLen {
			break
		}

		// Check if this run is RLE compressible (run of identical bytes in target)
		rleByte := target[diffStart]
		rleLen := 1
		for diffStart+rleLen < maxLen && target[diffStart+rleLen] == rleByte && rleLen < MaxRecSize {
			rleLen++
		}

		// Also check how many of those bytes actually differ from source
		diffCountInRLE := 0
		for i := 0; i < rleLen; i++ {
			srcByte := byte(0)
			if diffStart+i < len(source) {
				srcByte = source[diffStart+i]
			}
			if target[diffStart+i] != srcByte {
				diffCountInRLE++
			}
		}

		if rleLen >= RLEMinRun && diffCountInRLE >= 3 {
			// Write RLE record
			offset := diffStart
			if offset == EOFMarker {
				// Offset cannot be 0x454F46! Back up 1 byte if possible
				if offset > 0 {
					offset--
					// Can't easily back up RLE unless source[offset] == rleByte
					// Instead, start with a 1-byte simple record, then the rest
					writeSimpleRecord(buf, offset, target[offset:offset+1])
					offset++
					// rleLen decreases by 0 or 1
				}
			}

			writeRLERecord(buf, offset, rleLen, rleByte)
			cursor = diffStart + rleLen
			continue
		}

		// Find diff end for simple record
		diffEnd := diffStart + 1
		for diffEnd < maxLen && (diffEnd-diffStart) < MaxRecSize {
			srcByte := byte(0)
			if diffEnd < len(source) {
				srcByte = source[diffEnd]
			}
			if target[diffEnd] == srcByte {
				// Check lookahead: if next 6 bytes also match, stop record
				matchRun := 1
				for diffEnd+matchRun < maxLen && matchRun < 6 {
					sb := byte(0)
					if diffEnd+matchRun < len(source) {
						sb = source[diffEnd+matchRun]
					}
					if target[diffEnd+matchRun] != sb {
						break
					}
					matchRun++
				}
				if matchRun >= 6 {
					break
				}
			}
			diffEnd++
		}

		recData := target[diffStart:diffEnd]
		offset := diffStart

		// Handle EOF collision: offset == 0x454F46
		if offset == EOFMarker {
			if offset > 0 {
				offset--
				recData = target[offset:diffEnd]
			}
		}

		writeSimpleRecord(buf, offset, recData)
		cursor = diffEnd
	}

	buf.WriteString(EOF)

	// If target is smaller than source, write truncate size
	if len(target) < len(source) {
		trunc := len(target)
		buf.WriteByte(byte(trunc >> 16))
		buf.WriteByte(byte(trunc >> 8))
		buf.WriteByte(byte(trunc))
	}

	return buf.Bytes(), nil
}

func writeSimpleRecord(buf *bytes.Buffer, offset int, data []byte) {
	buf.WriteByte(byte(offset >> 16))
	buf.WriteByte(byte(offset >> 8))
	buf.WriteByte(byte(offset))

	length := uint16(len(data))
	buf.WriteByte(byte(length >> 8))
	buf.WriteByte(byte(length))

	buf.Write(data)
}

func writeRLERecord(buf *bytes.Buffer, offset int, length int, val byte) {
	buf.WriteByte(byte(offset >> 16))
	buf.WriteByte(byte(offset >> 8))
	buf.WriteByte(byte(offset))

	// Size 0 indicates RLE
	buf.WriteByte(0x00)
	buf.WriteByte(0x00)

	buf.WriteByte(byte(length >> 8))
	buf.WriteByte(byte(length))

	buf.WriteByte(val)
}
