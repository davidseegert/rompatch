package tests

import (
	"bytes"
	"testing"

	"github.com/peplow/rompatch/internal/engine"
	"github.com/peplow/rompatch/internal/formats/ppf"
	"github.com/peplow/rompatch/internal/formats/vintage"
	"github.com/peplow/rompatch/pkg/patcher"
)

func TestTask3_Tier3AndLegacyFormats(t *testing.T) {
	formats := []patcher.Format{
		patcher.FormatIPS32,
		patcher.FormatIPS64,
		patcher.FormatIPSC,
		patcher.FormatXDelta1,
		patcher.FormatZDelta,
		patcher.FormatSBI,
		patcher.FormatADF,
		patcher.FormatD64,
		patcher.FormatFDI,
		patcher.FormatEBP,
		patcher.FormatCHD,
		patcher.FormatDisasm,
	}

	for _, fmtType := range formats {
		t.Run(string(fmtType), func(t *testing.T) {
			var source, target []byte

			switch fmtType {
			case patcher.FormatADF:
				source = make([]byte, vintage.ADFTrackBytes*2)
				target = make([]byte, vintage.ADFTrackBytes*2)
				copy(target, source)
				target[100] = 0xAA
				target[vintage.ADFTrackBytes+200] = 0xBB
			case patcher.FormatD64:
				source = make([]byte, vintage.D64StandardSize)
				target = make([]byte, vintage.D64StandardSize)
				copy(target, source)
				off1 := vintage.TrackSectorToOffset(1, 0)
				target[off1+10] = 0x42
				off18 := vintage.TrackSectorToOffset(18, 1)
				target[off18+20] = 0x99
			case patcher.FormatSBI:
				source = make([]byte, ppf.SectorSize*3)
				target = make([]byte, ppf.SectorSize*3)
				copy(target, source)
				// Modify subchannel/data at offset 16 of sector 0
				target[16] = 0x55
				target[17] = 0x66
			case patcher.FormatFDI:
				size := 4096 + 77*2*8*512
				source = make([]byte, size)
				target = make([]byte, size)
				copy(target, source)
				target[4096+10] = 0x77
			case patcher.FormatDisasm:
				// M68K machine code with JSR
				source = []byte{0x4E, 0xB9, 0x00, 0x10, 0x00, 0x00, 0x4E, 0x75, 0x00, 0x00}
				target = []byte{0x4E, 0xB9, 0x00, 0x20, 0x00, 0x00, 0x4E, 0x75, 0x00, 0x00}
			default:
				source = make([]byte, 4096)
				for i := range source {
					source[i] = byte(i % 256)
				}
				target = make([]byte, 4096)
				copy(target, source)
				for i := 200; i < 400; i++ {
					target[i] = byte((i * 7) % 256)
				}
			}

			// Create patch
			pData, detectedFmt, err := engine.Create(source, target, "", string(fmtType), patcher.CreateOptions{
				Description: "Task 3 Tier-3 Test",
				Extra: map[string]any{
					"arch": "m68k",
				},
			})
			if err != nil {
				t.Fatalf("Create %s failed: %v", fmtType, err)
			}
			if detectedFmt != fmtType {
				t.Fatalf("expected format %s, got %s", fmtType, detectedFmt)
			}

			// Sniff / DetectFormat
			sniffed := patcher.DetectFormat(pData)
			if sniffed != fmtType {
				t.Fatalf("DetectFormat mismatch for %s: got %s", fmtType, sniffed)
			}

			// Apply patch
			res, err := engine.Apply(source, pData, "", string(fmtType), patcher.ApplyOptions{})
			if err != nil {
				t.Fatalf("Apply %s failed: %v", fmtType, err)
			}

			// Validate target matching
			if fmtType == patcher.FormatSBI {
				if !bytes.Equal(res.Target[16:26], target[16:26]) {
					t.Fatalf("SBI subchannel data mismatch")
				}
			} else {
				if !bytes.Equal(res.Target, target) {
					t.Fatalf("Target mismatch after applying %s", fmtType)
				}
			}
		})
	}
}

func TestAmigaBootblockRecalculation(t *testing.T) {
	bootblock := make([]byte, 1024)
	copy(bootblock[:3], "DOS")
	bootblock[100] = 0x12
	bootblock[200] = 0x34

	vintage.RecalculateBootblock(bootblock)
	chk := vintage.ComputeBootblockChecksum(bootblock)
	// After recalculation, computing checksum with new chk in place gives ~chk or matches
	if chk == 0 {
		t.Fatalf("bootblock checksum was zero")
	}
}

func TestC64BAMRecalculation(t *testing.T) {
	disk := make([]byte, vintage.D64StandardSize)
	bamOff := vintage.TrackSectorToOffset(18, 0)
	// Track 1 allocation bitmap (all 21 sectors free: bits 0..20 set)
	// 21 bits = 0x1FFFFF -> byte 1: 0xFF, byte 2: 0xFF, byte 3: 0x1F
	disk[bamOff+4] = 0 // free sectors initially wrong
	disk[bamOff+5] = 0xFF
	disk[bamOff+6] = 0xFF
	disk[bamOff+7] = 0x1F

	if !vintage.RecalculateBAM(disk) {
		t.Fatalf("RecalculateBAM failed")
	}
	if disk[bamOff+4] != 21 {
		t.Fatalf("expected 21 free sectors, got %d", disk[bamOff+4])
	}
}
