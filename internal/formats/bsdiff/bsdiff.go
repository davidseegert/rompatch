package bsdiff

import (
	"bytes"
	cbzip2 "compress/bzip2"
	"fmt"
	"io"

	wbzip2 "github.com/dsnet/compress/bzip2"
	"github.com/peplow/rompatch/pkg/patcher"
)

const (
	MagicBSDIFF40 = "BSDIFF40"
	HeaderSize    = 32
)

type Patcher struct{}

func New() *Patcher {
	return &Patcher{}
}

func (p *Patcher) Format() patcher.Format {
	return patcher.FormatBSDiff
}

func Sniff(data []byte) bool {
	return len(data) >= 8 && string(data[:8]) == MagicBSDIFF40
}

func decodeInt64(buf []byte) int64 {
	y := int64(buf[7] & 0x7F)
	for i := 6; i >= 0; i-- {
		y = (y << 8) | int64(buf[i])
	}
	if (buf[7] & 0x80) != 0 {
		y = -y
	}
	return y
}

func encodeInt64(val int64) [8]byte {
	var buf [8]byte
	var neg bool
	if val < 0 {
		neg = true
		val = -val
	}
	for i := 0; i < 8; i++ {
		buf[i] = byte(val & 0xFF)
		val >>= 8
	}
	if neg {
		buf[7] |= 0x80
	}
	return buf
}

type Header struct {
	CtrlLen uint64
	DiffLen uint64
	NewSize uint64
}

func ParseHeader(patchData []byte) (*Header, error) {
	if len(patchData) < HeaderSize {
		return nil, &patcher.InvalidPatchError{Reason: "BSDIFF40 patch smaller than 32-byte header"}
	}

	if string(patchData[:8]) != MagicBSDIFF40 {
		return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("invalid BSDIFF magic: %q", string(patchData[:8]))}
	}

	ctrlLen := decodeInt64(patchData[8:16])
	diffLen := decodeInt64(patchData[16:24])
	newSize := decodeInt64(patchData[24:32])

	if ctrlLen < 0 || diffLen < 0 || newSize < 0 {
		return nil, &patcher.InvalidPatchError{Reason: "negative block length in BSDIFF40 header"}
	}

	ctrlEnd := uint64(HeaderSize) + uint64(ctrlLen)
	diffEnd := ctrlEnd + uint64(diffLen)
	if diffEnd > uint64(len(patchData)) {
		return nil, &patcher.InvalidPatchError{Reason: "BSDIFF40 patch truncated or incomplete blocks"}
	}

	return &Header{
		CtrlLen: uint64(ctrlLen),
		DiffLen: uint64(diffLen),
		NewSize: uint64(newSize),
	}, nil
}

func (p *Patcher) Info(patchData []byte) (*patcher.PatchInfo, error) {
	hdr, err := ParseHeader(patchData)
	if err != nil {
		return nil, err
	}

	targetSize := hdr.NewSize
	extra := map[string]any{
		"ctrlBlockSize":  hdr.CtrlLen,
		"diffBlockSize":  hdr.DiffLen,
		"extraBlockSize": uint64(len(patchData)) - (uint64(HeaderSize) + hdr.CtrlLen + hdr.DiffLen),
	}

	return &patcher.PatchInfo{
		Format:      patcher.FormatBSDiff,
		Description: "BSDIFF 4.0 Binary Differential Patch",
		TargetSize:  &targetSize,
		Extra:       extra,
	}, nil
}

func (p *Patcher) Apply(source []byte, patchData []byte, opts patcher.ApplyOptions) ([]byte, error) {
	hdr, err := ParseHeader(patchData)
	if err != nil {
		return nil, err
	}

	ctrlStart := HeaderSize
	diffStart := ctrlStart + int(hdr.CtrlLen)
	extraStart := diffStart + int(hdr.DiffLen)

	ctrlReader := cbzip2.NewReader(bytes.NewReader(patchData[ctrlStart:diffStart]))
	diffReader := cbzip2.NewReader(bytes.NewReader(patchData[diffStart:extraStart]))
	extraReader := cbzip2.NewReader(bytes.NewReader(patchData[extraStart:]))

	target := make([]byte, hdr.NewSize)

	var oldPos int64
	var newPos int64

	var ctrlBuf [24]byte

	for newPos < int64(hdr.NewSize) {
		if _, err := io.ReadFull(ctrlReader, ctrlBuf[:]); err != nil {
			return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("corrupt BSDIFF control stream: %v", err)}
		}

		x := decodeInt64(ctrlBuf[0:8])
		y := decodeInt64(ctrlBuf[8:16])
		z := decodeInt64(ctrlBuf[16:24])

		if x < 0 || y < 0 {
			return nil, &patcher.InvalidPatchError{Reason: "negative segment length in BSDIFF control triplet"}
		}

		if newPos+x > int64(hdr.NewSize) {
			return nil, &patcher.InvalidPatchError{Reason: "BSDIFF add segment exceeds target file size"}
		}

		// Read x bytes from diffReader into target
		diffChunk := make([]byte, x)
		if _, err := io.ReadFull(diffReader, diffChunk); err != nil {
			return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("corrupt BSDIFF diff stream: %v", err)}
		}

		for i := int64(0); i < x; i++ {
			var srcVal byte
			if oldPos+i >= 0 && oldPos+i < int64(len(source)) {
				srcVal = source[oldPos+i]
			}
			target[newPos+i] = srcVal + diffChunk[i]
		}
		newPos += x
		oldPos += x

		if newPos+y > int64(hdr.NewSize) {
			return nil, &patcher.InvalidPatchError{Reason: "BSDIFF extra segment exceeds target file size"}
		}

		// Read y bytes from extraReader into target
		if y > 0 {
			if _, err := io.ReadFull(extraReader, target[newPos:newPos+y]); err != nil {
				return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("corrupt BSDIFF extra stream: %v", err)}
			}
			newPos += y
		}

		oldPos += z
	}

	return target, nil
}

// Create generates a valid BSDIFF 4.0 patch comparing source and target.
func Create(source, target []byte, opts patcher.CreateOptions) ([]byte, error) {
	// Build control, diff, and extra streams
	ctrlBuf := new(bytes.Buffer)
	diffBuf := new(bytes.Buffer)
	extraBuf := new(bytes.Buffer)

	srcLen := int64(len(source))
	tgtLen := int64(len(target))

	var srcPos int64
	var tgtPos int64

	for tgtPos < tgtLen {
		// Identify diff chunk
		addStart := tgtPos
		var addLen int64
		for tgtPos < tgtLen && srcPos < srcLen {
			addLen++
			tgtPos++
			srcPos++
		}

		var copyLen int64
		if tgtPos < tgtLen && srcPos >= srcLen {
			copyLen = tgtLen - tgtPos
			extraBuf.Write(target[tgtPos : tgtPos+copyLen])
			tgtPos += copyLen
		}

		// Write diff block
		for i := int64(0); i < addLen; i++ {
			s := source[addStart+i]
			t := target[addStart+i]
			diffBuf.WriteByte(t - s)
		}

		var seek int64 = 0

		// Write triplet to ctrlBuf
		xBytes := encodeInt64(addLen)
		yBytes := encodeInt64(copyLen)
		zBytes := encodeInt64(seek)

		ctrlBuf.Write(xBytes[:])
		ctrlBuf.Write(yBytes[:])
		ctrlBuf.Write(zBytes[:])
	}

	// Compress each stream using bzip2
	compCtrl := new(bytes.Buffer)
	wCtrl, err := wbzip2.NewWriter(compCtrl, &wbzip2.WriterConfig{Level: 9})
	if err != nil {
		return nil, err
	}
	if _, err := wCtrl.Write(ctrlBuf.Bytes()); err != nil {
		return nil, err
	}
	if err := wCtrl.Close(); err != nil {
		return nil, err
	}

	compDiff := new(bytes.Buffer)
	wDiff, err := wbzip2.NewWriter(compDiff, &wbzip2.WriterConfig{Level: 9})
	if err != nil {
		return nil, err
	}
	if _, err := wDiff.Write(diffBuf.Bytes()); err != nil {
		return nil, err
	}
	if err := wDiff.Close(); err != nil {
		return nil, err
	}

	compExtra := new(bytes.Buffer)
	wExtra, err := wbzip2.NewWriter(compExtra, &wbzip2.WriterConfig{Level: 9})
	if err != nil {
		return nil, err
	}
	if _, err := wExtra.Write(extraBuf.Bytes()); err != nil {
		return nil, err
	}
	if err := wExtra.Close(); err != nil {
		return nil, err
	}

	// Assemble final BSDIFF40 file
	finalBuf := new(bytes.Buffer)
	finalBuf.WriteString(MagicBSDIFF40)

	ctrlLenEnc := encodeInt64(int64(compCtrl.Len()))
	diffLenEnc := encodeInt64(int64(compDiff.Len()))
	newSizeEnc := encodeInt64(tgtLen)

	finalBuf.Write(ctrlLenEnc[:])
	finalBuf.Write(diffLenEnc[:])
	finalBuf.Write(newSizeEnc[:])

	finalBuf.Write(compCtrl.Bytes())
	finalBuf.Write(compDiff.Bytes())
	finalBuf.Write(compExtra.Bytes())

	return finalBuf.Bytes(), nil
}
