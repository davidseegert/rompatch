package vintage

import (
	"bytes"
	"encoding/binary"

	"github.com/peplow/rompatch/pkg/patcher"
)

// PC-98 & Sharp X68000 Disk Formats:
// FDI (Floppy Disk Image) headers:
// Bytes 0..3: Magic or 0x00000000
// Typically 4096-byte header with geometry:
// [FDD Type: 4B][Header Size: 4B][Sector Size: 4B][Sectors/Track: 4B][Heads: 4B][Cylinders: 4B]
// HDI (Hard Disk Image) headers:
// 4096-byte header:
// [Header Size: 4B][HDD Type: 4B][Sector Size: 4B][Sectors: 4B][Heads: 4B][Cylinders: 4B]
// FDI/HDI diff format supports geometry-aware delta application.

const (
	FDIMagic = "FDID" // FDI Diff Magic
)

type FDIHeader struct {
	HeaderSize uint32
	SectorSize uint32
	Sectors    uint32
	Heads      uint32
	Cylinders  uint32
}

type PatcherFDI struct{}

func NewFDI() *PatcherFDI {
	return &PatcherFDI{}
}

func (p *PatcherFDI) Format() patcher.Format {
	return patcher.FormatFDI
}

func SniffFDI(data []byte) bool {
	return len(data) >= 4 && string(data[:4]) == FDIMagic
}

func (p *PatcherFDI) Info(patchData []byte) (*patcher.PatchInfo, error) {
	if !SniffFDI(patchData) {
		return nil, &patcher.InvalidPatchError{Reason: "missing FDID magic"}
	}
	r := bytes.NewReader(patchData[4:])
	var geom FDIHeader
	if err := binary.Read(r, binary.LittleEndian, &geom); err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "failed reading geometry"}
	}
	var targetSize uint64
	if err := binary.Read(r, binary.LittleEndian, &targetSize); err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "failed reading targetSize"}
	}

	return &patcher.PatchInfo{
		Format:     patcher.FormatFDI,
		TargetSize: &targetSize,
		Extra: map[string]any{
			"sectorSize": geom.SectorSize,
			"sectors":    geom.Sectors,
			"heads":      geom.Heads,
			"cylinders":  geom.Cylinders,
		},
	}, nil
}

func (p *PatcherFDI) Apply(source []byte, patchData []byte, opts patcher.ApplyOptions) ([]byte, error) {
	if !SniffFDI(patchData) {
		return nil, &patcher.InvalidPatchError{Reason: "missing FDID magic"}
	}
	r := bytes.NewReader(patchData[4:])
	var geom FDIHeader
	if err := binary.Read(r, binary.LittleEndian, &geom); err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "failed reading geometry"}
	}
	var targetSize uint64
	if err := binary.Read(r, binary.LittleEndian, &targetSize); err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "failed reading targetSize"}
	}

	target := make([]byte, targetSize)
	copy(target, source)

	var numRecords uint32
	if err := binary.Read(r, binary.LittleEndian, &numRecords); err != nil {
		return nil, err
	}

	for i := uint32(0); i < numRecords; i++ {
		var cyl, head, sec uint16
		var lenData uint32
		if err := binary.Read(r, binary.LittleEndian, &cyl); err != nil {
			return nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &head); err != nil {
			return nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &sec); err != nil {
			return nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &lenData); err != nil {
			return nil, err
		}

		offset := uint64(geom.HeaderSize) + (uint64(cyl)*uint64(geom.Heads)*uint64(geom.Sectors)+uint64(head)*uint64(geom.Sectors)+uint64(sec))*uint64(geom.SectorSize)
		data := make([]byte, lenData)
		if _, err := r.Read(data); err != nil {
			return nil, err
		}

		if offset+uint64(lenData) <= uint64(len(target)) {
			copy(target[offset:], data)
		}
	}

	return target, nil
}

func CreateFDI(source, target []byte, opts patcher.CreateOptions) ([]byte, error) {
	buf := new(bytes.Buffer)
	buf.WriteString(FDIMagic)

	geom := FDIHeader{
		HeaderSize: 4096,
		SectorSize: 512,
		Sectors:    8,
		Heads:      2,
		Cylinders:  77,
	}
	binary.Write(buf, binary.LittleEndian, &geom)
	binary.Write(buf, binary.LittleEndian, uint64(len(target)))

	type rec struct {
		cyl, head, sec uint16
		data           []byte
	}
	records := make([]rec, 0)

	secSize := int(geom.SectorSize)
	numSec := int(geom.Sectors)
	numHeads := int(geom.Heads)
	numCyl := int(geom.Cylinders)

	for c := 0; c < numCyl; c++ {
		for h := 0; h < numHeads; h++ {
			for s := 0; s < numSec; s++ {
				offset := int(geom.HeaderSize) + (c*numHeads*numSec+h*numSec+s)*secSize
				if offset+secSize <= len(target) {
					tSec := target[offset : offset+secSize]
					var sSec []byte
					if offset+secSize <= len(source) {
						sSec = source[offset : offset+secSize]
					}
					if !bytes.Equal(sSec, tSec) {
						records = append(records, rec{
							cyl:  uint16(c),
							head: uint16(h),
							sec:  uint16(s),
							data: tSec,
						})
					}
				}
			}
		}
	}

	binary.Write(buf, binary.LittleEndian, uint32(len(records)))
	for _, r := range records {
		binary.Write(buf, binary.LittleEndian, r.cyl)
		binary.Write(buf, binary.LittleEndian, r.head)
		binary.Write(buf, binary.LittleEndian, r.sec)
		binary.Write(buf, binary.LittleEndian, uint32(len(r.data)))
		buf.Write(r.data)
	}

	return buf.Bytes(), nil
}
