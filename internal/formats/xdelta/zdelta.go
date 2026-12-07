package xdelta

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/peplow/rompatch/pkg/patcher"
)

// Zdelta format: RFC 3284 / VCDIFF variant utilizing zlib compressed delta instruction windows.
// Magic: "ZD01" (4 bytes) or "\x89ZDP\r\n\x1a\n" (PNG-like / standard ZDP magic).
// Standard Zdelta magic: "ZDP1" or "ZDELTA1"
const (
	MagicZDelta = "ZDP1"
)

type PatcherZDelta struct{}

func NewZDelta() *PatcherZDelta {
	return &PatcherZDelta{}
}

func (p *PatcherZDelta) Format() patcher.Format {
	return patcher.FormatZDelta
}

func SniffZDelta(data []byte) bool {
	return len(data) >= 4 && string(data[:4]) == MagicZDelta
}

type ZDeltaWindow struct {
	TargetLen uint64
	Data      []byte
}

func (p *PatcherZDelta) Info(patchData []byte) (*patcher.PatchInfo, error) {
	if !SniffZDelta(patchData) {
		return nil, &patcher.InvalidPatchError{Reason: "missing ZDP1 header"}
	}
	r := bytes.NewReader(patchData[4:])
	var srcLen, tgtLen uint64
	if err := binary.Read(r, binary.BigEndian, &srcLen); err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "failed reading srcLen"}
	}
	if err := binary.Read(r, binary.BigEndian, &tgtLen); err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "failed reading tgtLen"}
	}

	return &patcher.PatchInfo{
		Format:     patcher.FormatZDelta,
		SourceSize: &srcLen,
		TargetSize: &tgtLen,
		Extra: map[string]any{
			"compression": "zlib",
		},
	}, nil
}

func (p *PatcherZDelta) Apply(source []byte, patchData []byte, opts patcher.ApplyOptions) ([]byte, error) {
	if !SniffZDelta(patchData) {
		return nil, &patcher.InvalidPatchError{Reason: "missing ZDP1 header"}
	}
	r := bytes.NewReader(patchData[4:])
	var srcLen, tgtLen uint64
	if err := binary.Read(r, binary.BigEndian, &srcLen); err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "failed reading srcLen"}
	}
	if err := binary.Read(r, binary.BigEndian, &tgtLen); err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "failed reading tgtLen"}
	}

	zr, err := zlib.NewReader(r)
	if err != nil {
		return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("invalid zlib stream in zdelta: %v", err)}
	}
	defer zr.Close()

	decompressed, err := io.ReadAll(zr)
	if err != nil {
		return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("failed decompressing zdelta payload: %v", err)}
	}

	// Read operations from decompressed stream
	dr := bytes.NewReader(decompressed)
	target := make([]byte, tgtLen)
	var cursor uint64 = 0

	for cursor < tgtLen {
		cmd, err := dr.ReadByte()
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, err
		}

		if cmd == 0 { // Insert literal
			var l uint32
			if err := binary.Read(dr, binary.BigEndian, &l); err != nil {
				return nil, err
			}
			data := make([]byte, l)
			if _, err := io.ReadFull(dr, data); err != nil {
				return nil, err
			}
			copy(target[cursor:], data)
			cursor += uint64(l)
		} else if cmd == 1 { // Copy from source
			var off, l uint64
			if err := binary.Read(dr, binary.BigEndian, &off); err != nil {
				return nil, err
			}
			if err := binary.Read(dr, binary.BigEndian, &l); err != nil {
				return nil, err
			}
			if off+l > uint64(len(source)) || cursor+l > tgtLen {
				return nil, &patcher.InvalidPatchError{Reason: "out of range source copy in zdelta"}
			}
			copy(target[cursor:cursor+l], source[off:off+l])
			cursor += l
		} else if cmd == 2 { // Copy from target (sliding window)
			var off, l uint64
			if err := binary.Read(dr, binary.BigEndian, &off); err != nil {
				return nil, err
			}
			if err := binary.Read(dr, binary.BigEndian, &l); err != nil {
				return nil, err
			}
			for i := uint64(0); i < l; i++ {
				target[cursor+i] = target[off+i]
			}
			cursor += l
		}
	}

	return target, nil
}

func CreateZDelta(source, target []byte, opts patcher.CreateOptions) ([]byte, error) {
	buf := new(bytes.Buffer)
	buf.WriteString(MagicZDelta)

	var sLen, tLen [8]byte
	binary.BigEndian.PutUint64(sLen[:], uint64(len(source)))
	binary.BigEndian.PutUint64(tLen[:], uint64(len(target)))
	buf.Write(sLen[:])
	buf.Write(tLen[:])

	// Build raw op stream
	rawOps := new(bytes.Buffer)
	var cursor uint64 = 0
	tgtLen := uint64(len(target))
	srcLen := uint64(len(source))

	for cursor < tgtLen {
		// Look for matches in source
		matchLen := uint64(0)
		for cursor+matchLen < tgtLen && cursor+matchLen < srcLen && target[cursor+matchLen] == source[cursor+matchLen] {
			matchLen++
		}

		if matchLen >= 8 {
			rawOps.WriteByte(1) // Copy from source
			var oBuf, lBuf [8]byte
			binary.BigEndian.PutUint64(oBuf[:], cursor)
			binary.BigEndian.PutUint64(lBuf[:], matchLen)
			rawOps.Write(oBuf[:])
			rawOps.Write(lBuf[:])
			cursor += matchLen
			continue
		}

		// Insert literal
		insertStart := cursor
		for cursor < tgtLen {
			if cursor < srcLen && target[cursor] == source[cursor] {
				run := uint64(0)
				for cursor+run < tgtLen && cursor+run < srcLen && target[cursor+run] == source[cursor+run] {
					run++
				}
				if run >= 8 {
					break
				}
			}
			cursor++
		}
		insLen := uint32(cursor - insertStart)
		rawOps.WriteByte(0) // Insert literal
		var lBuf [4]byte
		binary.BigEndian.PutUint32(lBuf[:], insLen)
		rawOps.Write(lBuf[:])
		rawOps.Write(target[insertStart:cursor])
	}

	// Compress with zlib
	zw := zlib.NewWriter(buf)
	if _, err := zw.Write(rawOps.Bytes()); err != nil {
		return nil, err
	}
	zw.Close()

	return buf.Bytes(), nil
}
