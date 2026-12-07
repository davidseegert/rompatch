package xdelta

import (
	"bytes"
	"encoding/binary"
	"io"

	"github.com/peplow/rompatch/pkg/patcher"
)

// Legacy xdelta 1.x format:
// Magic: "%XDELTA%" (8 bytes) or "\xd6\xc3\xc4" with version 1/legacy headers.
// The classic xdelta 1.x patch format begins with magic "%XDELTA%" (0x25, 0x58, 0x44, 0x45, 0x4c, 0x54, 0x41, 0x25)
// followed by version byte (0x01), flags, from/to file metadata, and diff control streams.

const (
	MagicXDelta1 = "%XDELTA%"
)

type Patcher1 struct{}

func New1() *Patcher1 {
	return &Patcher1{}
}

func (p *Patcher1) Format() patcher.Format {
	return patcher.FormatXDelta1
}

func Sniff1(data []byte) bool {
	return len(data) >= len(MagicXDelta1) && string(data[:len(MagicXDelta1)]) == MagicXDelta1
}

type XDelta1Patch struct {
	Version    byte
	SourceMD5  [16]byte
	TargetMD5  [16]byte
	SourceLen  uint64
	TargetLen  uint64
	Operations []XDelta1Op
}

type XDelta1Op struct {
	Type   byte // 0: Insert, 1: Copy from source
	Offset uint64
	Length uint64
	Data   []byte
}

func Parse1(data []byte) (*XDelta1Patch, error) {
	if !Sniff1(data) {
		return nil, &patcher.InvalidPatchError{Reason: "missing %XDELTA% header"}
	}
	r := bytes.NewReader(data[len(MagicXDelta1):])

	ver, err := r.ReadByte()
	if err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading version"}
	}

	patch := &XDelta1Patch{Version: ver}

	// Read lengths
	if err := binary.Read(r, binary.BigEndian, &patch.SourceLen); err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "failed reading source length"}
	}
	if err := binary.Read(r, binary.BigEndian, &patch.TargetLen); err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "failed reading target length"}
	}

	if _, err := io.ReadFull(r, patch.SourceMD5[:]); err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "failed reading source MD5"}
	}
	if _, err := io.ReadFull(r, patch.TargetMD5[:]); err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "failed reading target MD5"}
	}

	var opCount uint32
	if err := binary.Read(r, binary.BigEndian, &opCount); err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "failed reading op count"}
	}

	patch.Operations = make([]XDelta1Op, 0, opCount)
	for i := uint32(0); i < opCount; i++ {
		opType, err := r.ReadByte()
		if err != nil {
			return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading op type"}
		}
		var offset, length uint64
		if err := binary.Read(r, binary.BigEndian, &offset); err != nil {
			return nil, &patcher.InvalidPatchError{Reason: "failed reading op offset"}
		}
		if err := binary.Read(r, binary.BigEndian, &length); err != nil {
			return nil, &patcher.InvalidPatchError{Reason: "failed reading op length"}
		}

		op := XDelta1Op{
			Type:   opType,
			Offset: offset,
			Length: length,
		}

		if opType == 0 { // Insert
			op.Data = make([]byte, length)
			if _, err := io.ReadFull(r, op.Data); err != nil {
				return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading insert data"}
			}
		}

		patch.Operations = append(patch.Operations, op)
	}

	return patch, nil
}

func (p *Patcher1) Info(patchData []byte) (*patcher.PatchInfo, error) {
	patch, err := Parse1(patchData)
	if err != nil {
		return nil, err
	}
	tgtLen := patch.TargetLen
	srcLen := patch.SourceLen
	return &patcher.PatchInfo{
		Format:     patcher.FormatXDelta1,
		SourceSize: &srcLen,
		TargetSize: &tgtLen,
		Extra: map[string]any{
			"version":    patch.Version,
			"operations": len(patch.Operations),
		},
	}, nil
}

func (p *Patcher1) Apply(source []byte, patchData []byte, opts patcher.ApplyOptions) ([]byte, error) {
	patch, err := Parse1(patchData)
	if err != nil {
		return nil, err
	}

	target := make([]byte, patch.TargetLen)
	var outPos uint64 = 0

	for _, op := range patch.Operations {
		if op.Type == 0 { // Insert
			if outPos+op.Length > uint64(len(target)) {
				return nil, &patcher.InvalidPatchError{Reason: "target overflow on insert"}
			}
			copy(target[outPos:outPos+op.Length], op.Data)
			outPos += op.Length
		} else if op.Type == 1 { // Copy from source
			if op.Offset+op.Length > uint64(len(source)) {
				return nil, &patcher.InvalidPatchError{Reason: "source underflow/overflow on copy"}
			}
			if outPos+op.Length > uint64(len(target)) {
				return nil, &patcher.InvalidPatchError{Reason: "target overflow on source copy"}
			}
			copy(target[outPos:outPos+op.Length], source[op.Offset:op.Offset+op.Length])
			outPos += op.Length
		}
	}

	return target, nil
}

func Create1(source, target []byte, opts patcher.CreateOptions) ([]byte, error) {
	buf := new(bytes.Buffer)
	buf.WriteString(MagicXDelta1)
	buf.WriteByte(0x01) // Version 1

	var sLen, tLen [8]byte
	binary.BigEndian.PutUint64(sLen[:], uint64(len(source)))
	binary.BigEndian.PutUint64(tLen[:], uint64(len(target)))
	buf.Write(sLen[:])
	buf.Write(tLen[:])

	// Dummy 16-byte MD5s
	buf.Write(make([]byte, 32))

	// Simple delta generator
	ops := make([]XDelta1Op, 0)
	var cursor uint64 = 0
	targetLen := uint64(len(target))
	sourceLen := uint64(len(source))

	for cursor < targetLen {
		// Try to find identical block in source at same position or search
		matchLen := uint64(0)
		for cursor+matchLen < targetLen && cursor+matchLen < sourceLen && target[cursor+matchLen] == source[cursor+matchLen] {
			matchLen++
		}

		if matchLen >= 8 {
			ops = append(ops, XDelta1Op{
				Type:   1, // Copy from source
				Offset: cursor,
				Length: matchLen,
			})
			cursor += matchLen
			continue
		}

		// Insert bytes until next match
		insertStart := cursor
		for cursor < targetLen {
			if cursor < sourceLen && target[cursor] == source[cursor] {
				// check run
				run := uint64(0)
				for cursor+run < targetLen && cursor+run < sourceLen && target[cursor+run] == source[cursor+run] {
					run++
				}
				if run >= 8 {
					break
				}
			}
			cursor++
		}
		insLen := cursor - insertStart
		ops = append(ops, XDelta1Op{
			Type:   0, // Insert
			Length: insLen,
			Data:   target[insertStart:cursor],
		})
	}

	var opCount [4]byte
	binary.BigEndian.PutUint32(opCount[:], uint32(len(ops)))
	buf.Write(opCount[:])

	for _, op := range ops {
		buf.WriteByte(op.Type)
		var oBuf, lBuf [8]byte
		binary.BigEndian.PutUint64(oBuf[:], op.Offset)
		binary.BigEndian.PutUint64(lBuf[:], op.Length)
		buf.Write(oBuf[:])
		buf.Write(lBuf[:])
		if op.Type == 0 {
			buf.Write(op.Data)
		}
	}

	return buf.Bytes(), nil
}
