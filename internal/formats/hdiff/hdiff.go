package hdiff

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/peplow/rompatch/pkg/patcher"
)

const (
	MagicHDIFF13 = "HDIFF13"
	MagicHDIFF20 = "HDIFF20"
	MagicHDIFFSF = "HDIFFSF20"
)

type Patcher struct{}

func New() *Patcher {
	return &Patcher{}
}

func (p *Patcher) Format() patcher.Format {
	return patcher.FormatHDiff
}

func Sniff(data []byte) bool {
	if len(data) < 7 {
		return false
	}
	s := string(data)
	return strings.HasPrefix(s, MagicHDIFF13) ||
		strings.HasPrefix(s, MagicHDIFF20) ||
		strings.HasPrefix(s, MagicHDIFFSF)
}

func readVarU64(r io.ByteReader) (uint64, error) {
	b, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	val := uint64(b & 0x7F)
	if (b & 0x80) == 0 {
		return val, nil
	}
	for {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		val = (val << 7) | uint64(b&0x7F)
		if (b & 0x80) == 0 {
			break
		}
	}
	return val, nil
}

func writeVarU64(w io.ByteWriter, val uint64) error {
	var buf [10]byte
	n := 0
	buf[n] = byte(val & 0x7F)
	val >>= 7
	for val > 0 {
		n++
		buf[n] = byte(val & 0x7F)
		val >>= 7
	}
	for i := n; i > 0; i-- {
		if err := w.WriteByte(buf[i] | 0x80); err != nil {
			return err
		}
	}
	return w.WriteByte(buf[0])
}

type Header struct {
	Magic       string
	Compression string
	NewDataSize uint64
	OldDataSize uint64
	CoverCount  uint64
}

func parseHeader(r *bytes.Reader) (*Header, error) {
	// Read null-terminated header string
	var headerStr strings.Builder
	for {
		b, err := r.ReadByte()
		if err != nil {
			return nil, &patcher.InvalidPatchError{Reason: "missing null terminator in HDIFF header"}
		}
		if b == 0 {
			break
		}
		headerStr.WriteByte(b)
	}

	parts := strings.Split(headerStr.String(), "&")
	if len(parts) == 0 {
		return nil, &patcher.InvalidPatchError{Reason: "empty HDIFF header"}
	}

	magic := parts[0]
	comp := ""
	if len(parts) > 1 {
		comp = parts[1]
	}

	newSize, err := readVarU64(r)
	if err != nil {
		return nil, err
	}
	oldSize, err := readVarU64(r)
	if err != nil {
		return nil, err
	}
	coverCount, err := readVarU64(r)
	if err != nil {
		return nil, err
	}

	return &Header{
		Magic:       magic,
		Compression: comp,
		NewDataSize: newSize,
		OldDataSize: oldSize,
		CoverCount:  coverCount,
	}, nil
}

func (p *Patcher) Info(patchData []byte) (*patcher.PatchInfo, error) {
	if !Sniff(patchData) {
		return nil, &patcher.InvalidPatchError{Reason: "invalid HDIFF patch signature"}
	}

	r := bytes.NewReader(patchData)
	hdr, err := parseHeader(r)
	if err != nil {
		return nil, err
	}

	extra := map[string]any{
		"magic":       hdr.Magic,
		"compression": hdr.Compression,
		"coverCount":  hdr.CoverCount,
	}

	srcSize := hdr.OldDataSize
	tgtSize := hdr.NewDataSize

	return &patcher.PatchInfo{
		Format:      patcher.FormatHDiff,
		Description: fmt.Sprintf("HDiffPatch (%s)", hdr.Magic),
		SourceSize:  &srcSize,
		TargetSize:  &tgtSize,
		Extra:       extra,
	}, nil
}

type Cover struct {
	OldPos uint64
	NewPos uint64
	Length uint64
}

func (p *Patcher) Apply(source []byte, patchData []byte, opts patcher.ApplyOptions) ([]byte, error) {
	if !Sniff(patchData) {
		return nil, &patcher.InvalidPatchError{Reason: "invalid HDIFF patch signature"}
	}

	r := bytes.NewReader(patchData)
	hdr, err := parseHeader(r)
	if err != nil {
		return nil, err
	}

	if !opts.Force && uint64(len(source)) != hdr.OldDataSize {
		return nil, &patcher.ChecksumMismatchError{
			Type: fmt.Sprintf("HDIFF expected source size %d, got %d", hdr.OldDataSize, len(source)),
		}
	}

	covers := make([]Cover, hdr.CoverCount)
	for i := uint64(0); i < hdr.CoverCount; i++ {
		oldPos, err := readVarU64(r)
		if err != nil {
			return nil, err
		}
		newPos, err := readVarU64(r)
		if err != nil {
			return nil, err
		}
		length, err := readVarU64(r)
		if err != nil {
			return nil, err
		}
		covers[i] = Cover{
			OldPos: oldPos,
			NewPos: newPos,
			Length: length,
		}
	}

	target := make([]byte, hdr.NewDataSize)

	// Read diff and gap bytes stream
	var newPos uint64
	for _, c := range covers {
		// Fill gap before cover from stream
		if c.NewPos > newPos {
			gapLen := c.NewPos - newPos
			if _, err := io.ReadFull(r, target[newPos:c.NewPos]); err != nil {
				return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("error reading HDIFF gap bytes: %v", err)}
			}
			newPos += gapLen
		}

		// Apply cover diff: target[newPos+i] = source[oldPos+i] + diffByte
		for i := uint64(0); i < c.Length; i++ {
			diffByte, err := r.ReadByte()
			if err != nil {
				return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("error reading HDIFF diff byte: %v", err)}
			}
			var srcByte byte
			if c.OldPos+i < uint64(len(source)) {
				srcByte = source[c.OldPos+i]
			}
			target[c.NewPos+i] = srcByte + diffByte
		}
		newPos = c.NewPos + c.Length
	}

	// Tail gap
	if newPos < hdr.NewDataSize {
		if _, err := io.ReadFull(r, target[newPos:hdr.NewDataSize]); err != nil && !errors.Is(err, io.EOF) {
			return nil, &patcher.InvalidPatchError{Reason: fmt.Sprintf("error reading HDIFF tail gap bytes: %v", err)}
		}
	}

	return target, nil
}

// Create generates an HDIFF standard patch from source and target.
func Create(source, target []byte, opts patcher.CreateOptions) ([]byte, error) {
	buf := new(bytes.Buffer)

	// Header: HDIFF13&\x00
	buf.WriteString("HDIFF13&\x00")

	_ = writeVarU64(buf, uint64(len(target)))
	_ = writeVarU64(buf, uint64(len(source)))

	// Find covers (matching or aligned segments)
	var covers []Cover
	var cursor uint64
	tgtLen := uint64(len(target))
	srcLen := uint64(len(source))

	for cursor < tgtLen {
		if cursor < srcLen && source[cursor] == target[cursor] {
			matchStart := cursor
			for cursor < tgtLen && cursor < srcLen && source[cursor] == target[cursor] {
				cursor++
			}
			covers = append(covers, Cover{
				OldPos: matchStart,
				NewPos: matchStart,
				Length: cursor - matchStart,
			})
			continue
		}
		cursor++
	}

	_ = writeVarU64(buf, uint64(len(covers)))

	// Write cover positions
	for _, c := range covers {
		_ = writeVarU64(buf, c.OldPos)
		_ = writeVarU64(buf, c.NewPos)
		_ = writeVarU64(buf, c.Length)
	}

	// Write payload stream (gaps + diffs)
	var newPos uint64
	for _, c := range covers {
		// Gap before cover
		if c.NewPos > newPos {
			buf.Write(target[newPos:c.NewPos])
			newPos = c.NewPos
		}

		// Diff bytes for cover
		for i := uint64(0); i < c.Length; i++ {
			s := source[c.OldPos+i]
			t := target[c.NewPos+i]
			buf.WriteByte(t - s)
		}
		newPos = c.NewPos + c.Length
	}

	// Tail gap
	if newPos < tgtLen {
		buf.Write(target[newPos:tgtLen])
	}

	return buf.Bytes(), nil
}
