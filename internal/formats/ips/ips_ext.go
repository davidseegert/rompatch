package ips

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/peplow/rompatch/pkg/patcher"
)

const (
	MagicIPS32 = "IPS32"
	EEOF32     = "EEOF" // 4 bytes EEOF
	MagicIPS64 = "IPS64"
	EEOF64     = "EEOF" // 4 bytes EEOF
)

// Patcher32 implements the Patcher interface for IPS32.
type Patcher32 struct{}

func New32() *Patcher32 {
	return &Patcher32{}
}

func (p *Patcher32) Format() patcher.Format {
	return patcher.FormatIPS32
}

// Sniff32 returns true if data starts with IPS32.
func Sniff32(data []byte) bool {
	return len(data) >= 5 && string(data[:5]) == MagicIPS32
}

// Patcher64 implements the Patcher interface for IPS64.
type Patcher64 struct{}

func New64() *Patcher64 {
	return &Patcher64{}
}

func (p *Patcher64) Format() patcher.Format {
	return patcher.FormatIPS64
}

// Sniff64 returns true if data starts with IPS64.
func Sniff64(data []byte) bool {
	return len(data) >= 5 && string(data[:5]) == MagicIPS64
}

type ExtRecord struct {
	Offset uint64
	Length uint32
	Data   []byte
	IsRLE  bool
	RLEVal byte
}

type ExtPatch struct {
	Is64        bool
	Records     []ExtRecord
	TruncateVal *uint64
}

// ParseExt parses an IPS32 or IPS64 patch.
func ParseExt(patchData []byte, is64 bool) (*ExtPatch, error) {
	magic := MagicIPS32
	offsetSize := 4
	if is64 {
		magic = MagicIPS64
		offsetSize = 8
	}

	if len(patchData) < len(magic)+4 {
		return nil, &patcher.InvalidPatchError{Reason: "patch data too short"}
	}
	if string(patchData[:len(magic)]) != magic {
		return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("invalid %s magic header", magic)}
	}

	patch := &ExtPatch{
		Is64:    is64,
		Records: make([]ExtRecord, 0),
	}

	idx := len(magic)
	eeofBytes := []byte(EEOF32)

	for idx < len(patchData) {
		// Check for EEOF
		if idx+4 <= len(patchData) && bytes.Equal(patchData[idx:idx+4], eeofBytes) {
			idx += 4
			// Optional truncate after EEOF
			if idx+offsetSize <= len(patchData) {
				var trunc uint64
				if is64 {
					trunc = binary.BigEndian.Uint64(patchData[idx : idx+8])
				} else {
					trunc = uint64(binary.BigEndian.Uint32(patchData[idx : idx+4]))
				}
				patch.TruncateVal = &trunc
			}
			break
		}

		if idx+offsetSize+2 > len(patchData) {
			return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading record header"}
		}

		var offset uint64
		if is64 {
			offset = binary.BigEndian.Uint64(patchData[idx : idx+8])
			idx += 8
		} else {
			offset = uint64(binary.BigEndian.Uint32(patchData[idx : idx+4]))
			idx += 4
		}

		length := binary.BigEndian.Uint16(patchData[idx : idx+2])
		idx += 2

		if length == 0 {
			// RLE record
			if idx+3 > len(patchData) {
				return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading RLE record"}
			}
			rleLen := binary.BigEndian.Uint16(patchData[idx : idx+2])
			rleByte := patchData[idx+2]
			idx += 3

			patch.Records = append(patch.Records, ExtRecord{
				Offset: offset,
				Length: uint32(rleLen),
				IsRLE:  true,
				RLEVal: rleByte,
			})
		} else {
			if idx+int(length) > len(patchData) {
				return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading record data"}
			}
			data := patchData[idx : idx+int(length)]
			idx += int(length)

			patch.Records = append(patch.Records, ExtRecord{
				Offset: offset,
				Length: uint32(length),
				Data:   data,
			})
		}
	}

	return patch, nil
}

func (p *Patcher32) Info(patchData []byte) (*patcher.PatchInfo, error) {
	patch, err := ParseExt(patchData, false)
	if err != nil {
		return nil, err
	}
	var maxEnd uint64
	for _, r := range patch.Records {
		end := r.Offset + uint64(r.Length)
		if end > maxEnd {
			maxEnd = end
		}
	}
	tgtSize := maxEnd
	if patch.TruncateVal != nil {
		tgtSize = *patch.TruncateVal
	}
	return &patcher.PatchInfo{
		Format:     patcher.FormatIPS32,
		TargetSize: &tgtSize,
		Extra: map[string]any{
			"records": len(patch.Records),
		},
	}, nil
}

func (p *Patcher32) Apply(source []byte, patchData []byte, opts patcher.ApplyOptions) ([]byte, error) {
	patch, err := ParseExt(patchData, false)
	if err != nil {
		return nil, err
	}
	return applyExt(source, patch)
}

func (p *Patcher64) Info(patchData []byte) (*patcher.PatchInfo, error) {
	patch, err := ParseExt(patchData, true)
	if err != nil {
		return nil, err
	}
	var maxEnd uint64
	for _, r := range patch.Records {
		end := r.Offset + uint64(r.Length)
		if end > maxEnd {
			maxEnd = end
		}
	}
	tgtSize := maxEnd
	if patch.TruncateVal != nil {
		tgtSize = *patch.TruncateVal
	}
	return &patcher.PatchInfo{
		Format:     patcher.FormatIPS64,
		TargetSize: &tgtSize,
		Extra: map[string]any{
			"records": len(patch.Records),
		},
	}, nil
}

func (p *Patcher64) Apply(source []byte, patchData []byte, opts patcher.ApplyOptions) ([]byte, error) {
	patch, err := ParseExt(patchData, true)
	if err != nil {
		return nil, err
	}
	return applyExt(source, patch)
}

func applyExt(source []byte, patch *ExtPatch) ([]byte, error) {
	targetLen := uint64(len(source))
	for _, rec := range patch.Records {
		end := rec.Offset + uint64(rec.Length)
		if end > targetLen {
			targetLen = end
		}
	}
	if patch.TruncateVal != nil {
		targetLen = *patch.TruncateVal
	}

	target := make([]byte, targetLen)
	copy(target, source)

	for _, rec := range patch.Records {
		if rec.Offset >= uint64(len(target)) {
			continue
		}
		if rec.IsRLE {
			end := rec.Offset + uint64(rec.Length)
			if end > uint64(len(target)) {
				end = uint64(len(target))
			}
			for i := rec.Offset; i < end; i++ {
				target[i] = rec.RLEVal
			}
		} else {
			end := rec.Offset + uint64(len(rec.Data))
			if end > uint64(len(target)) {
				end = uint64(len(target))
			}
			copy(target[rec.Offset:end], rec.Data[:end-rec.Offset])
		}
	}

	return target, nil
}

// CreateExt builds an IPS32 or IPS64 patch.
func CreateExt(source, target []byte, is64 bool, opts patcher.CreateOptions) ([]byte, error) {
	buf := new(bytes.Buffer)
	if is64 {
		buf.WriteString(MagicIPS64)
	} else {
		buf.WriteString(MagicIPS32)
	}

	maxLen := len(target)
	cursor := 0

	for cursor < maxLen {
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

		// Check for RLE
		rleByte := target[diffStart]
		rleLen := 1
		for diffStart+rleLen < maxLen && target[diffStart+rleLen] == rleByte && rleLen < MaxRecSize {
			rleLen++
		}

		diffCount := 0
		for i := 0; i < rleLen; i++ {
			srcByte := byte(0)
			if diffStart+i < len(source) {
				srcByte = source[diffStart+i]
			}
			if target[diffStart+i] != srcByte {
				diffCount++
			}
		}

		if rleLen >= 8 && diffCount >= 3 {
			writeExtOffset(buf, uint64(diffStart), is64)
			buf.Write([]byte{0x00, 0x00}) // Size 0 indicates RLE
			var rLen [2]byte
			binary.BigEndian.PutUint16(rLen[:], uint16(rleLen))
			buf.Write(rLen[:])
			buf.WriteByte(rleByte)
			cursor = diffStart + rleLen
			continue
		}

		diffEnd := diffStart + 1
		for diffEnd < maxLen && (diffEnd-diffStart) < MaxRecSize {
			srcByte := byte(0)
			if diffEnd < len(source) {
				srcByte = source[diffEnd]
			}
			if target[diffEnd] == srcByte {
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
		writeExtOffset(buf, uint64(diffStart), is64)
		var sLen [2]byte
		binary.BigEndian.PutUint16(sLen[:], uint16(len(recData)))
		buf.Write(sLen[:])
		buf.Write(recData)

		cursor = diffEnd
	}

	buf.WriteString(EEOF32)
	if len(target) < len(source) {
		writeExtOffset(buf, uint64(len(target)), is64)
	}

	return buf.Bytes(), nil
}

func writeExtOffset(buf *bytes.Buffer, offset uint64, is64 bool) {
	if is64 {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], offset)
		buf.Write(b[:])
	} else {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(offset))
		buf.Write(b[:])
	}
}

func Create32(source, target []byte, opts patcher.CreateOptions) ([]byte, error) {
	return CreateExt(source, target, false, opts)
}

func Create64(source, target []byte, opts patcher.CreateOptions) ([]byte, error) {
	return CreateExt(source, target, true, opts)
}
