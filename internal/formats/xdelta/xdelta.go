package xdelta

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"

	"github.com/ably/vcdiff-go"
	"github.com/peplow/rompatch/pkg/patcher"
)

var (
	Magic = []byte{0xD6, 0xC3, 0xC4}
)

type Patcher struct{}

func New() *Patcher {
	return &Patcher{}
}

func (p *Patcher) Format() patcher.Format {
	return patcher.FormatXDelta
}

func (p *Patcher) Info(patchData []byte) (*patcher.PatchInfo, error) {
	if len(patchData) < 4 {
		return nil, &patcher.InvalidPatchError{Reason: "patch data too short"}
	}
	if !bytes.HasPrefix(patchData, Magic) {
		return nil, &patcher.InvalidPatchError{Reason: "missing VCDIFF magic header"}
	}

	delta, err := vcdiff.ParseDelta(patchData)
	if err != nil {
		return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("invalid VCDIFF delta: %v", err)}
	}

	var totalTargetSize uint64 = 0
	var sourceSize uint64 = 0
	var checksum *uint32
	extra := map[string]any{
		"windowsCount": len(delta.Windows),
		"version":      delta.Header.Version,
		"indicator":    delta.Header.Indicator,
	}

	for i, win := range delta.Windows {
		totalTargetSize += uint64(win.TargetWindowLength)
		if win.SourceSegmentSize > 0 && sourceSize == 0 {
			sourceSize = uint64(win.SourceSegmentPosition + win.SourceSegmentSize)
		}
		if win.HasChecksum && checksum == nil {
			chk := win.Checksum
			checksum = &chk
			extra[fmt.Sprintf("window_%d_adler32", i)] = win.Checksum
		}
	}

	var srcSizePtr *uint64
	if sourceSize > 0 {
		srcSizePtr = &sourceSize
	}

	return &patcher.PatchInfo{
		Format:      patcher.FormatXDelta,
		SourceSize:  srcSizePtr,
		TargetSize:  &totalTargetSize,
		TargetCRC32: checksum,
		Extra:       extra,
	}, nil
}

func (p *Patcher) Apply(source []byte, patchData []byte, opts patcher.ApplyOptions) ([]byte, error) {
	if len(patchData) < 4 {
		return nil, &patcher.InvalidPatchError{Reason: "patch data too short"}
	}
	if !bytes.HasPrefix(patchData, Magic) {
		return nil, &patcher.InvalidPatchError{Reason: "missing VCDIFF magic header"}
	}

	target, err := vcdiff.Decode(source, patchData)
	if err != nil {
		return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("VCDIFF decode error: %v", err)}
	}

	return target, nil
}

func encodeVarint(val uint32) []byte {
	if val == 0 {
		return []byte{0}
	}
	var digits []byte
	for val > 0 {
		digits = append([]byte{byte(val & 0x7F)}, digits...)
		val >>= 7
	}
	for i := 0; i < len(digits)-1; i++ {
		digits[i] |= 0x80
	}
	return digits
}

// Create generates a VCDIFF/xdelta patch from source and target.
// If xdelta3 is in PATH, it uses xdelta3 for optimal compression.
// Otherwise, it falls back to a pure Go RFC 3284 encoder.
func Create(source, target []byte, opts patcher.CreateOptions) ([]byte, error) {
	if xdeltaPath, err := exec.LookPath("xdelta3"); err == nil {
		patch, err := createWithXdelta3(xdeltaPath, source, target)
		if err == nil {
			return patch, nil
		}
	}

	return createPureGo(source, target)
}

func createWithXdelta3(xdeltaPath string, source, target []byte) ([]byte, error) {
	srcFile, err := os.CreateTemp("", "rompatch-src-*.tmp")
	if err != nil {
		return nil, err
	}
	defer os.Remove(srcFile.Name())
	if _, err := srcFile.Write(source); err != nil {
		srcFile.Close()
		return nil, err
	}
	srcFile.Close()

	tgtFile, err := os.CreateTemp("", "rompatch-tgt-*.tmp")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tgtFile.Name())
	if _, err := tgtFile.Write(target); err != nil {
		tgtFile.Close()
		return nil, err
	}
	tgtFile.Close()

	patchFile, err := os.CreateTemp("", "rompatch-patch-*.tmp")
	if err != nil {
		return nil, err
	}
	patchName := patchFile.Name()
	patchFile.Close()
	defer os.Remove(patchName)

	cmd := exec.Command(xdeltaPath, "-e", "-f", "-s", srcFile.Name(), tgtFile.Name(), patchName)
	if err := cmd.Run(); err != nil {
		return nil, err
	}

	return os.ReadFile(patchName)
}

func createPureGo(source, target []byte) ([]byte, error) {
	// RFC 3284 VCDIFF stream
	header := []byte{0xD6, 0xC3, 0xC4, 0x00, 0x00} // magic + version 0 + Hdr_Indicator 0

	dataSec := new(bytes.Buffer)
	instSec := new(bytes.Buffer)
	addrSec := new(bytes.Buffer)

	// Single window: VCD_SOURCE (0x01)
	srcLen := len(source)
	tgtLen := len(target)

	// Quick sliding window matcher against source
	targetOffset := 0
	for targetOffset < tgtLen {
		maxMatchLen := 0
		maxMatchOffset := 0

		// Search for matches in source if source is not empty
		if srcLen > 0 {
			targetRem := tgtLen - targetOffset
			limit := 4
			for sOff := 0; sOff+limit <= srcLen; sOff++ {
				mLen := 0
				for sOff+mLen < srcLen && targetOffset+mLen < tgtLen && source[sOff+mLen] == target[targetOffset+mLen] {
					mLen++
				}
				if mLen >= 8 && mLen > maxMatchLen {
					maxMatchLen = mLen
					maxMatchOffset = sOff
					if mLen >= targetRem {
						break
					}
				}
			}
		}

		if maxMatchLen >= 8 {
			// Emit COPY: opcode 19 is COPY mode 0 (SELF), size 0
			instSec.WriteByte(19)
			instSec.Write(encodeVarint(uint32(maxMatchLen)))
			addrSec.Write(encodeVarint(uint32(maxMatchOffset)))
			targetOffset += maxMatchLen
		} else {
			// Find literal run length up to next good match or end
			litEnd := targetOffset + 1
			for litEnd < tgtLen && (litEnd-targetOffset) < 16384 {
				// quick check if starting at litEnd we have a >=8 byte match in source
				foundMatch := false
				if srcLen > 0 && litEnd+8 <= tgtLen {
					for sOff := 0; sOff+8 <= srcLen; sOff++ {
						if bytes.Equal(source[sOff:sOff+8], target[litEnd:litEnd+8]) {
							foundMatch = true
							break
						}
					}
				}
				if foundMatch {
					break
				}
				litEnd++
			}

			litLen := litEnd - targetOffset
			// Opcode 1 is ADD size 0
			instSec.WriteByte(1)
			instSec.Write(encodeVarint(uint32(litLen)))
			dataSec.Write(target[targetOffset:litEnd])
			targetOffset = litEnd
		}
	}

	winBuf := new(bytes.Buffer)
	if srcLen > 0 {
		winBuf.WriteByte(0x01) // VCD_SOURCE
		winBuf.Write(encodeVarint(uint32(srcLen)))
		winBuf.Write(encodeVarint(0)) // source position
	} else {
		winBuf.WriteByte(0x00) // no source
	}

	deltaEncodingLen := len(encodeVarint(uint32(tgtLen))) +
		1 + // Delta_Indicator
		len(encodeVarint(uint32(dataSec.Len()))) +
		len(encodeVarint(uint32(instSec.Len()))) +
		len(encodeVarint(uint32(addrSec.Len()))) +
		dataSec.Len() + instSec.Len() + addrSec.Len()

	winBuf.Write(encodeVarint(uint32(deltaEncodingLen)))
	winBuf.Write(encodeVarint(uint32(tgtLen)))
	winBuf.WriteByte(0x00) // Delta_Indicator (no secondary compression)

	winBuf.Write(encodeVarint(uint32(dataSec.Len())))
	winBuf.Write(encodeVarint(uint32(instSec.Len())))
	winBuf.Write(encodeVarint(uint32(addrSec.Len())))

	winBuf.Write(dataSec.Bytes())
	winBuf.Write(instSec.Bytes())
	winBuf.Write(addrSec.Bytes())

	result := append(header, winBuf.Bytes()...)
	return result, nil
}
