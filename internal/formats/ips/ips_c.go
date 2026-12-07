package ips

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"

	"github.com/peplow/rompatch/pkg/patcher"
)

// IPS-C (IPSC) format: standard IPS stream with a 4-byte CRC32 trailer (either target CRC32 or source/target CRC32).
// Standard IPS-C: Magic PATCH, records, EOF, followed by 4-byte Target CRC32 (little endian or big endian, standard is big-endian or IEEE little-endian).
// We support both and also 8-byte [Source CRC32 (4B)][Target CRC32 (4B)].

type PatcherC struct{}

func NewC() *PatcherC {
	return &PatcherC{}
}

func (p *PatcherC) Format() patcher.Format {
	return patcher.FormatIPSC
}

func SniffC(data []byte) bool {
	// Standard IPS is >= 8 bytes ("PATCH" + "EOF")
	// IPS-C has "PATCH" at start, "EOF" near end with 4 or 8 bytes CRC32 trailing after EOF
	if len(data) < 12 || string(data[:5]) != Magic {
		return false
	}
	eofPos := bytes.LastIndex(data, []byte("EOF"))
	if eofPos == -1 {
		return false
	}
	trailerLen := len(data) - (eofPos + 3)
	// Truncation in IPS is 3 bytes. If trailer is 4 bytes or 8 bytes, or 3+4=7 bytes, it's IPS-C.
	return trailerLen == 4 || trailerLen == 8 || trailerLen == 7
}

func (p *PatcherC) Info(patchData []byte) (*patcher.PatchInfo, error) {
	patch, err := Parse(patchData)
	if err != nil {
		return nil, err
	}

	info, err := (&Patcher{}).Info(patchData)
	if err != nil {
		return nil, err
	}
	info.Format = patcher.FormatIPSC

	eofPos := bytes.LastIndex(patchData, []byte("EOF"))
	if eofPos != -1 {
		rem := patchData[eofPos+3:]
		if patch.Truncate != nil && len(rem) >= 3 {
			rem = rem[3:]
		}
		if len(rem) == 4 {
			crc := binary.BigEndian.Uint32(rem)
			info.TargetCRC32 = &crc
		} else if len(rem) >= 8 {
			srcCRC := binary.BigEndian.Uint32(rem[:4])
			tgtCRC := binary.BigEndian.Uint32(rem[4:8])
			info.SourceCRC32 = &srcCRC
			info.TargetCRC32 = &tgtCRC
		}
	}

	return info, nil
}

func (p *PatcherC) Apply(source []byte, patchData []byte, opts patcher.ApplyOptions) ([]byte, error) {
	info, err := p.Info(patchData)
	if err != nil {
		return nil, err
	}

	if info.SourceCRC32 != nil && !opts.Force {
		actualSrcCRC := crc32.ChecksumIEEE(source)
		if actualSrcCRC != *info.SourceCRC32 {
			return nil, &patcher.ChecksumMismatchError{
				Type:     "source",
				Expected: *info.SourceCRC32,
				Actual:   actualSrcCRC,
			}
		}
	}

	target, err := (&Patcher{}).Apply(source, patchData, opts)
	if err != nil {
		return nil, err
	}

	if info.TargetCRC32 != nil && !opts.Force {
		actualTgtCRC := crc32.ChecksumIEEE(target)
		if actualTgtCRC != *info.TargetCRC32 {
			return nil, &patcher.ChecksumMismatchError{
				Type:     "target",
				Expected: *info.TargetCRC32,
				Actual:   actualTgtCRC,
			}
		}
	}

	return target, nil
}

func CreateC(source, target []byte, opts patcher.CreateOptions) ([]byte, error) {
	ipsBytes, err := Create(source, target, opts)
	if err != nil {
		return nil, err
	}

	srcCRC := crc32.ChecksumIEEE(source)
	tgtCRC := crc32.ChecksumIEEE(target)

	buf := new(bytes.Buffer)
	buf.Write(ipsBytes)

	var crcBuf [8]byte
	binary.BigEndian.PutUint32(crcBuf[:4], srcCRC)
	binary.BigEndian.PutUint32(crcBuf[4:], tgtCRC)
	buf.Write(crcBuf[:])

	return buf.Bytes(), nil
}
