package ppf

import (
	"bytes"
	"io"

	"github.com/peplow/rompatch/pkg/patcher"
)

// SBI file format specification:
// Magic: "SBI\0" (4 bytes: 0x53, 0x42, 0x49, 0x00)
// Followed by records:
// [Minute: 1B (BCD)][Second: 1B (BCD)][Frame: 1B (BCD)][Mode: 1B][Q-Subchannel Data: 10B (or 14B depending on mode)]
// LibCrypt protection replaces sector Q-subchannel subcode data (10-byte or 12-byte Q subchannel payload).
// SBI patches are applied directly to raw CD-ROM .bin / .img dumps or subchannel files (.sub / .sbi).
// In raw 2352-byte CD images, sector LBA = (Minute * 60 + Second) * 75 + Frame - 150.

const (
	MagicSBI = "SBI\x00"
)

type SBIRecord struct {
	Min   byte
	Sec   byte
	Frame byte
	Mode  byte
	Data  []byte
}

type PatcherSBI struct{}

func NewSBI() *PatcherSBI {
	return &PatcherSBI{}
}

func (p *PatcherSBI) Format() patcher.Format {
	return patcher.FormatSBI
}

func SniffSBI(data []byte) bool {
	return len(data) >= 4 && string(data[:4]) == MagicSBI
}

func bcdToDec(b byte) int {
	return int((b>>4)*10 + (b & 0x0F))
}

func decToBcd(n int) byte {
	return byte(((n / 10) << 4) | (n % 10))
}

// ParseSBI parses an SBI subchannel patch file.
func ParseSBI(data []byte) ([]SBIRecord, error) {
	if !SniffSBI(data) {
		return nil, &patcher.InvalidPatchError{Reason: "missing SBI\\0 magic header"}
	}

	records := make([]SBIRecord, 0)
	r := bytes.NewReader(data[4:])

	for r.Len() > 0 {
		var msf [3]byte
		if _, err := io.ReadFull(r, msf[:]); err != nil {
			if err == io.EOF {
				break
			}
			return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading MSF"}
		}
		mode, err := r.ReadByte()
		if err != nil {
			return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading mode"}
		}

		// Mode 1: 10 bytes Q-subchannel data
		// Mode 2: 3 bytes (unused / reserved)
		// Mode 3: 14 bytes Q-subchannel data
		var dataLen int
		switch mode {
		case 1:
			dataLen = 10
		case 2:
			dataLen = 3
		case 3:
			dataLen = 14
		default:
			dataLen = 10
		}

		qData := make([]byte, dataLen)
		if _, err := io.ReadFull(r, qData); err != nil {
			return nil, &patcher.InvalidPatchError{Reason: "unexpected EOF reading Q data"}
		}

		records = append(records, SBIRecord{
			Min:   msf[0],
			Sec:   msf[1],
			Frame: msf[2],
			Mode:  mode,
			Data:  qData,
		})
	}

	return records, nil
}

func (p *PatcherSBI) Info(patchData []byte) (*patcher.PatchInfo, error) {
	records, err := ParseSBI(patchData)
	if err != nil {
		return nil, err
	}

	return &patcher.PatchInfo{
		Format: patcher.FormatSBI,
		Extra: map[string]any{
			"sbiRecords": len(records),
		},
	}, nil
}

func (p *PatcherSBI) Apply(source []byte, patchData []byte, opts patcher.ApplyOptions) ([]byte, error) {
	records, err := ParseSBI(patchData)
	if err != nil {
		return nil, err
	}

	target := make([]byte, len(source))
	copy(target, source)

	// If image is raw 2352-byte sector CD image or subchannel stream (96 bytes/sector)
	isRaw2352 := (len(target) % SectorSize) == 0
	isSub96 := (len(target) % 96) == 0

	for _, rec := range records {
		m := bcdToDec(rec.Min)
		s := bcdToDec(rec.Sec)
		f := bcdToDec(rec.Frame)

		// LBA computation
		lba := (m*60+s)*75 + f
		if lba >= 150 {
			lba -= 150
		}

		if isRaw2352 {
			secOffset := uint64(lba) * SectorSize
			// Q-subchannel data in raw 2352 image or attached subchannel:
			// In raw 2352 sector, subheader / data begins at byte 16.
			// When patched into CD images without 96-byte deinterleaved subchannel,
			// LibCrypt checks the subchannel or data sectors. If sector is within range:
			if secOffset+uint64(len(rec.Data)) <= uint64(len(target)) {
				// Inject into sector header / subchannel payload area (offset 16)
				copy(target[secOffset+16:secOffset+16+uint64(len(rec.Data))], rec.Data)
				RecalculateSector(target[secOffset : secOffset+SectorSize])
			}
		} else if isSub96 {
			subOffset := uint64(lba) * 96
			if subOffset+12+uint64(len(rec.Data)) <= uint64(len(target)) {
				// Subchannel Q begins at offset 12 in 96-byte subcode block
				copy(target[subOffset+12:subOffset+12+uint64(len(rec.Data))], rec.Data)
			}
		} else {
			// Linear subchannel byte injection
			if uint64(lba*10)+uint64(len(rec.Data)) <= uint64(len(target)) {
				copy(target[uint64(lba*10):uint64(lba*10)+uint64(len(rec.Data))], rec.Data)
			}
		}
	}

	return target, nil
}

func CreateSBI(source, target []byte, opts patcher.CreateOptions) ([]byte, error) {
	buf := new(bytes.Buffer)
	buf.WriteString(MagicSBI)

	// Invert or diff comparison
	// For every changed 2352 sector or 96 byte subchannel, write SBI entry
	if len(target)%SectorSize == 0 && len(source)%SectorSize == 0 {
		numSectors := len(target) / SectorSize
		for s := 0; s < numSectors; s++ {
			off := s * SectorSize
			if !bytes.Equal(source[off+16:off+26], target[off+16:off+26]) {
				lba := s + 150
				f := lba % 75
				secTotal := lba / 75
				sec := secTotal % 60
				min := secTotal / 60

				buf.WriteByte(decToBcd(min))
				buf.WriteByte(decToBcd(sec))
				buf.WriteByte(decToBcd(f))
				buf.WriteByte(1) // Mode 1
				buf.Write(target[off+16 : off+26])
			}
		}
	}

	return buf.Bytes(), nil
}
