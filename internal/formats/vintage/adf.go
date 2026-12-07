package vintage

import (
	"bytes"
	"encoding/binary"

	"github.com/peplow/rompatch/pkg/patcher"
)

// Amiga ADF specifications:
// Standard Amiga DD floppy: 80 cylinders * 2 heads = 160 tracks.
// 11 sectors per track, 512 bytes per sector.
// Total size: 80 * 2 * 11 * 512 = 901,120 bytes (880 KB).
// HD floppy: 80 * 2 * 22 * 512 = 1,802,240 bytes (1.76 MB).
// Bootblock: First 2 sectors (1024 bytes) of Track 0.
// Bytes 0..3: "DOS\0" (OFS) or "DOS\1" (FFS), etc.
// Bytes 4..7: Bootblock Checksum (32-bit big-endian, sum with carry of all 256 longwords in bootblock == 0xFFFFFFFF or ~sum == sum).

const (
	ADFTrackBytes   = 11 * 512 // 5,632 bytes per track
	ADFStandardSize = 901120
	ADFMagic        = "ADFD" // ADF Diff format
)

type PatcherADF struct{}

func NewADF() *PatcherADF {
	return &PatcherADF{}
}

func (p *PatcherADF) Format() patcher.Format {
	return patcher.FormatADF
}

func SniffADF(data []byte) bool {
	return len(data) >= 4 && string(data[:4]) == ADFMagic
}

// ComputeBootblockChecksum calculates the Amiga 32-bit checksum for the first 1024 bytes.
func ComputeBootblockChecksum(bootblock []byte) uint32 {
	if len(bootblock) < 1024 {
		return 0
	}
	var sum uint32 = 0
	for i := 0; i < 1024; i += 4 {
		if i == 4 {
			// Skip existing checksum field during calculation
			continue
		}
		val := binary.BigEndian.Uint32(bootblock[i : i+4])
		prev := sum
		sum += val
		if sum < prev {
			sum++ // Add carry bit
		}
	}
	return ^sum // Complement
}

// RecalculateBootblock updates the checksum at bytes 4..7 if first 3 bytes are "DOS".
func RecalculateBootblock(disk []byte) bool {
	if len(disk) < 1024 || string(disk[:3]) != "DOS" {
		return false
	}
	chk := ComputeBootblockChecksum(disk[:1024])
	binary.BigEndian.PutUint32(disk[4:8], chk)
	return true
}

type ADFDiffRecord struct {
	Track  uint16
	Sector uint8
	Data   []byte
}

func (p *PatcherADF) Info(patchData []byte) (*patcher.PatchInfo, error) {
	if !SniffADF(patchData) {
		return nil, &patcher.InvalidPatchError{Reason: "missing ADFD magic header"}
	}
	var targetSize uint64 = ADFStandardSize
	return &patcher.PatchInfo{
		Format:     patcher.FormatADF,
		TargetSize: &targetSize,
		Extra: map[string]any{
			"platform": "Commodore Amiga",
		},
	}, nil
}

func (p *PatcherADF) Apply(source []byte, patchData []byte, opts patcher.ApplyOptions) ([]byte, error) {
	if !SniffADF(patchData) {
		return nil, &patcher.InvalidPatchError{Reason: "missing ADFD magic header"}
	}

	r := bytes.NewReader(patchData[4:])
	var targetLen uint32
	if err := binary.Read(r, binary.BigEndian, &targetLen); err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "failed reading target length"}
	}

	target := make([]byte, targetLen)
	copy(target, source)

	var recordCount uint32
	if err := binary.Read(r, binary.BigEndian, &recordCount); err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "failed reading record count"}
	}

	for i := uint32(0); i < recordCount; i++ {
		var track uint16
		var sector uint8
		var length uint16
		if err := binary.Read(r, binary.BigEndian, &track); err != nil {
			return nil, err
		}
		if err := binary.Read(r, binary.BigEndian, &sector); err != nil {
			return nil, err
		}
		if err := binary.Read(r, binary.BigEndian, &length); err != nil {
			return nil, err
		}

		offset := uint64(track)*ADFTrackBytes + uint64(sector)*512
		data := make([]byte, length)
		if n, err := r.Read(data); err != nil || n != int(length) {
			return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading sector delta"}
		}

		if offset+uint64(length) <= uint64(len(target)) {
			copy(target[offset:], data)
		}
	}

	// Recalculate bootblock checksum if modified and requested
	if !opts.NoQuirks {
		RecalculateBootblock(target)
	}

	return target, nil
}

func CreateADF(source, target []byte, opts patcher.CreateOptions) ([]byte, error) {
	buf := new(bytes.Buffer)
	buf.WriteString(ADFMagic)

	var tLen [4]byte
	binary.BigEndian.PutUint32(tLen[:], uint32(len(target)))
	buf.Write(tLen[:])

	records := make([]ADFDiffRecord, 0)
	numTracks := len(target) / ADFTrackBytes
	if numTracks > 160 {
		numTracks = 160
	}

	for t := 0; t < numTracks; t++ {
		for s := 0; s < 11; s++ {
			offset := t*ADFTrackBytes + s*512
			if offset+512 <= len(target) {
				tgtSec := target[offset : offset+512]
				var srcSec []byte
				if offset+512 <= len(source) {
					srcSec = source[offset : offset+512]
				}
				if !bytes.Equal(srcSec, tgtSec) {
					records = append(records, ADFDiffRecord{
						Track:  uint16(t),
						Sector: uint8(s),
						Data:   tgtSec,
					})
				}
			}
		}
	}

	var rCount [4]byte
	binary.BigEndian.PutUint32(rCount[:], uint32(len(records)))
	buf.Write(rCount[:])

	for _, rec := range records {
		var trkBuf [2]byte
		binary.BigEndian.PutUint16(trkBuf[:], rec.Track)
		buf.Write(trkBuf[:])
		buf.WriteByte(rec.Sector)
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(rec.Data)))
		buf.Write(lenBuf[:])
		buf.Write(rec.Data)
	}

	return buf.Bytes(), nil
}
