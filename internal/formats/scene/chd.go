package scene

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"io"

	"github.com/peplow/rompatch/pkg/patcher"
)

// MAME CHD (Compressed Hunks of Data) Delta specifications:
// CHD format stores disk/media in fixed-size blocks called "hunks" (commonly 4KB to 64KB).
// Header V3/V4/V5 magic: "MComprHD" (8 bytes).
// In parent-clone CHD relationships, the clone CHD contains differential hunks:
// Each hunk in the clone is either:
// - Self-contained compressed hunk (zlib/flac/huffman/lzma/raw)
// - Parent hunk reference (read hunk unmodified from parent CHD)
// - Differential hunk (apply delta hunk onto parent hunk)

const (
	CHDMagic = "MComprHD"
)

type CHDHeader struct {
	Length      uint32
	Version     uint32
	Flags       uint32
	Compression uint32
	HunkBytes   uint32
	TotalHunks  uint32
	LogicalLen  uint64
	ParentMD5   [16]byte
	ParentSHA1  [20]byte
}

type PatcherCHD struct{}

func NewCHD() *PatcherCHD {
	return &PatcherCHD{}
}

func (p *PatcherCHD) Format() patcher.Format {
	return patcher.FormatCHD
}

func SniffCHD(data []byte) bool {
	return len(data) >= 8 && string(data[:8]) == CHDMagic
}

func (p *PatcherCHD) Info(patchData []byte) (*patcher.PatchInfo, error) {
	if !SniffCHD(patchData) {
		return nil, &patcher.InvalidPatchError{Reason: "missing MComprHD magic header"}
	}
	r := bytes.NewReader(patchData[8:])
	var length, version uint32
	if err := binary.Read(r, binary.BigEndian, &length); err != nil {
		return nil, err
	}
	if err := binary.Read(r, binary.BigEndian, &version); err != nil {
		return nil, err
	}

	var hunkBytes, totalHunks uint32
	var logicalLen uint64

	if version == 3 || version == 4 {
		var flags, comp uint32
		_ = binary.Read(r, binary.BigEndian, &flags)
		_ = binary.Read(r, binary.BigEndian, &comp)
		_ = binary.Read(r, binary.BigEndian, &hunkBytes)
		_ = binary.Read(r, binary.BigEndian, &totalHunks)
		_ = binary.Read(r, binary.BigEndian, &logicalLen)
	} else if version == 5 {
		// V5 header structure
		_ = binary.Read(r, binary.BigEndian, &logicalLen)
		var mapOff, mapEntries uint64
		_ = binary.Read(r, binary.BigEndian, &mapOff)
		_ = binary.Read(r, binary.BigEndian, &mapEntries)
		_ = binary.Read(r, binary.BigEndian, &hunkBytes)
		totalHunks = uint32(mapEntries)
	}

	if hunkBytes == 0 {
		hunkBytes = 4096
	}

	return &patcher.PatchInfo{
		Format:     patcher.FormatCHD,
		TargetSize: &logicalLen,
		Extra: map[string]any{
			"version":    version,
			"hunkBytes":  hunkBytes,
			"totalHunks": totalHunks,
		},
	}, nil
}

func (p *PatcherCHD) Apply(parentImage []byte, patchData []byte, opts patcher.ApplyOptions) ([]byte, error) {
	if !SniffCHD(patchData) {
		return nil, &patcher.InvalidPatchError{Reason: "missing MComprHD magic header"}
	}
	r := bytes.NewReader(patchData[8:])
	var headerLen, version uint32
	_ = binary.Read(r, binary.BigEndian, &headerLen)
	_ = binary.Read(r, binary.BigEndian, &version)

	var hunkBytes, totalHunks uint32
	var logicalLen uint64
	var flags, comp uint32
	_ = binary.Read(r, binary.BigEndian, &flags)
	_ = binary.Read(r, binary.BigEndian, &comp)
	_ = binary.Read(r, binary.BigEndian, &hunkBytes)
	_ = binary.Read(r, binary.BigEndian, &totalHunks)
	_ = binary.Read(r, binary.BigEndian, &logicalLen)

	if hunkBytes == 0 {
		hunkBytes = 4096
	}
	if logicalLen == 0 {
		logicalLen = uint64(totalHunks) * uint64(hunkBytes)
	}

	target := make([]byte, logicalLen)
	// Seed with parent
	copy(target, parentImage)

	// Seek to hunk map following header
	if int(headerLen) < len(patchData) {
		r.Reset(patchData[headerLen:])
	}

	for h := uint32(0); h < totalHunks; h++ {
		hunkType, err := r.ReadByte()
		if err != nil {
			break
		}

		targetOffset := uint64(h) * uint64(hunkBytes)
		if targetOffset >= logicalLen {
			break
		}

		currHunkSize := hunkBytes
		if targetOffset+uint64(currHunkSize) > logicalLen {
			currHunkSize = uint32(logicalLen - targetOffset)
		}

		switch hunkType {
		case 0:
			// Uncompressed hunk directly following
			raw := make([]byte, currHunkSize)
			if _, err := io.ReadFull(r, raw); err == nil {
				copy(target[targetOffset:], raw)
			}
		case 1:
			// Zlib compressed hunk
			var compSize uint32
			if err := binary.Read(r, binary.BigEndian, &compSize); err == nil {
				compData := make([]byte, compSize)
				if _, err := io.ReadFull(r, compData); err == nil {
					zr, err := zlib.NewReader(bytes.NewReader(compData))
					if err == nil {
						decomp, _ := io.ReadAll(zr)
						zr.Close()
						copy(target[targetOffset:], decomp)
					}
				}
			}
		case 2:
			// Parent hunk reference (already copied from parent)
			continue
		case 3:
			// Delta hunk (XOR delta with parent hunk)
			var compSize uint32
			if err := binary.Read(r, binary.BigEndian, &compSize); err == nil {
				compData := make([]byte, compSize)
				if _, err := io.ReadFull(r, compData); err == nil {
					zr, err := zlib.NewReader(bytes.NewReader(compData))
					if err == nil {
						delta, _ := io.ReadAll(zr)
						zr.Close()
						for i := 0; i < len(delta) && targetOffset+uint64(i) < logicalLen; i++ {
							target[targetOffset+uint64(i)] ^= delta[i]
						}
					}
				}
			}
		}
	}

	return target, nil
}

func CreateCHD(parent, target []byte, opts patcher.CreateOptions) ([]byte, error) {
	buf := new(bytes.Buffer)
	buf.WriteString(CHDMagic)

	headerLen := uint32(104)
	version := uint32(4)
	hunkBytes := uint32(4096)
	logicalLen := uint64(len(target))
	totalHunks := uint32((logicalLen + uint64(hunkBytes) - 1) / uint64(hunkBytes))

	binary.Write(buf, binary.BigEndian, headerLen)
	binary.Write(buf, binary.BigEndian, version)
	binary.Write(buf, binary.BigEndian, uint32(0)) // Flags
	binary.Write(buf, binary.BigEndian, uint32(1)) // Compression (zlib)
	binary.Write(buf, binary.BigEndian, hunkBytes)
	binary.Write(buf, binary.BigEndian, totalHunks)
	binary.Write(buf, binary.BigEndian, logicalLen)

	// Pad header to 104 bytes
	for buf.Len() < int(headerLen) {
		buf.WriteByte(0)
	}

	for h := uint32(0); h < totalHunks; h++ {
		start := uint64(h) * uint64(hunkBytes)
		end := start + uint64(hunkBytes)
		if end > logicalLen {
			end = logicalLen
		}

		tHunk := target[start:end]
		var pHunk []byte
		if start < uint64(len(parent)) {
			pEnd := end
			if pEnd > uint64(len(parent)) {
				pEnd = uint64(len(parent))
			}
			pHunk = parent[start:pEnd]
		}

		if bytes.Equal(tHunk, pHunk) {
			// Parent hunk reference
			buf.WriteByte(2)
		} else {
			// Differential XOR hunk with zlib
			delta := make([]byte, len(tHunk))
			for i := range tHunk {
				pb := byte(0)
				if i < len(pHunk) {
					pb = pHunk[i]
				}
				delta[i] = tHunk[i] ^ pb
			}

			compBuf := new(bytes.Buffer)
			zw := zlib.NewWriter(compBuf)
			zw.Write(delta)
			zw.Close()

			buf.WriteByte(3) // Delta hunk
			binary.Write(buf, binary.BigEndian, uint32(compBuf.Len()))
			buf.Write(compBuf.Bytes())
		}
	}

	return buf.Bytes(), nil
}
