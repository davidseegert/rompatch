package vintage

import (
	"bytes"
	"encoding/binary"

	"github.com/peplow/rompatch/pkg/patcher"
)

// Commodore 64 1541 Disk Image (.D64) specifications:
// Standard 35-track D64: 683 sectors total, 256 bytes per sector = 174,848 bytes.
// 40-track D64: 768 sectors = 196,608 bytes.
// Sector layout:
// Tracks 1-17: 21 sectors/track
// Tracks 18-24: 19 sectors/track (Track 18 = Directory / BAM)
// Tracks 25-30: 18 sectors/track
// Tracks 31-35: 17 sectors/track
// (Tracks 36-40: 17 sectors/track)
// BAM (Block Availability Map) is located at Track 18, Sector 0 (offset 0x16500 in standard D64).

const (
	D64Magic        = "D64D" // D64 Diff Magic
	D64StandardSize = 174848
)

var d64TrackSectors = []int{
	0,                                                                  // track 0 unused (1-indexed)
	21, 21, 21, 21, 21, 21, 21, 21, 21, 21, 21, 21, 21, 21, 21, 21, 21, // 1-17: 21
	19, 19, 19, 19, 19, 19, 19, // 18-24: 19
	18, 18, 18, 18, 18, 18, // 25-30: 18
	17, 17, 17, 17, 17, // 31-35: 17
	17, 17, 17, 17, 17, // 36-40: 17
}

// TrackSectorToOffset converts 1-indexed Track (1..40) and 0-indexed Sector to linear byte offset.
func TrackSectorToOffset(track int, sector int) int {
	if track < 1 || track >= len(d64TrackSectors) {
		return -1
	}
	sectorsBefore := 0
	for t := 1; t < track; t++ {
		sectorsBefore += d64TrackSectors[t]
	}
	return (sectorsBefore + sector) * 256
}

type PatcherD64 struct{}

func NewD64() *PatcherD64 {
	return &PatcherD64{}
}

func (p *PatcherD64) Format() patcher.Format {
	return patcher.FormatD64
}

func SniffD64(data []byte) bool {
	return len(data) >= 4 && string(data[:4]) == D64Magic
}

// RecalculateBAM updates free block counts in Track 18 Sector 0 based on bitmap entries.
func RecalculateBAM(disk []byte) bool {
	bamOffset := TrackSectorToOffset(18, 0)
	if bamOffset < 0 || bamOffset+256 > len(disk) {
		return false
	}

	bam := disk[bamOffset : bamOffset+256]
	// Standard 1541 BAM entries start at offset 4: 4 bytes per track (tracks 1..35)
	// byte 0: number of free sectors on this track
	// bytes 1..3: allocation bitmap (bit 1 = free, bit 0 = allocated)
	for t := 1; t <= 35; t++ {
		entryOffset := 4 + (t-1)*4
		if entryOffset+4 > 256 {
			break
		}
		numSectors := d64TrackSectors[t]
		bitmap := uint32(bam[entryOffset+1]) | (uint32(bam[entryOffset+2]) << 8) | (uint32(bam[entryOffset+3]) << 16)
		freeCount := byte(0)
		for s := 0; s < numSectors; s++ {
			if (bitmap & (1 << s)) != 0 {
				freeCount++
			}
		}
		bam[entryOffset] = freeCount
	}
	return true
}

func (p *PatcherD64) Info(patchData []byte) (*patcher.PatchInfo, error) {
	if !SniffD64(patchData) {
		return nil, &patcher.InvalidPatchError{Reason: "missing D64D header"}
	}
	var targetSize uint64 = D64StandardSize
	return &patcher.PatchInfo{
		Format:     patcher.FormatD64,
		TargetSize: &targetSize,
		Extra: map[string]any{
			"platform": "Commodore 64 1541",
		},
	}, nil
}

func (p *PatcherD64) Apply(source []byte, patchData []byte, opts patcher.ApplyOptions) ([]byte, error) {
	if !SniffD64(patchData) {
		return nil, &patcher.InvalidPatchError{Reason: "missing D64D header"}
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

	alteredTrack18 := false

	for i := uint32(0); i < recordCount; i++ {
		track, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		sector, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		var length uint16
		if err := binary.Read(r, binary.BigEndian, &length); err != nil {
			return nil, err
		}

		offset := TrackSectorToOffset(int(track), int(sector))
		data := make([]byte, length)
		if _, err := r.Read(data); err != nil {
			return nil, err
		}

		if offset >= 0 && offset+int(length) <= len(target) {
			copy(target[offset:], data)
			if track == 18 {
				alteredTrack18 = true
			}
		}
	}

	if alteredTrack18 && !opts.NoQuirks {
		RecalculateBAM(target)
	}

	return target, nil
}

func CreateD64(source, target []byte, opts patcher.CreateOptions) ([]byte, error) {
	buf := new(bytes.Buffer)
	buf.WriteString(D64Magic)

	var tLen [4]byte
	binary.BigEndian.PutUint32(tLen[:], uint32(len(target)))
	buf.Write(tLen[:])

	records := make([][258]byte, 0) // [track, sector, 256 bytes]
	for t := 1; t <= 35; t++ {
		numSec := d64TrackSectors[t]
		for s := 0; s < numSec; s++ {
			off := TrackSectorToOffset(t, s)
			if off >= 0 && off+256 <= len(target) {
				tgtSec := target[off : off+256]
				var srcSec []byte
				if off+256 <= len(source) {
					srcSec = source[off : off+256]
				}
				if !bytes.Equal(srcSec, tgtSec) {
					var item [258]byte
					item[0] = byte(t)
					item[1] = byte(s)
					copy(item[2:], tgtSec)
					records = append(records, item)
				}
			}
		}
	}

	var rCount [4]byte
	binary.BigEndian.PutUint32(rCount[:], uint32(len(records)))
	buf.Write(rCount[:])

	for _, rec := range records {
		buf.WriteByte(rec[0])
		buf.WriteByte(rec[1])
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], 256)
		buf.Write(lenBuf[:])
		buf.Write(rec[2:])
	}

	return buf.Bytes(), nil
}
