package quirks

import (
	"github.com/peplow/rompatch/internal/checksum"
	qchk "github.com/peplow/rompatch/internal/quirks/checksum"
	"github.com/peplow/rompatch/internal/quirks/genesis"
	"github.com/peplow/rompatch/internal/quirks/n64"
	"github.com/peplow/rompatch/internal/quirks/snes"
	"github.com/peplow/rompatch/internal/quirks/wonderswan"
)

// NormalizationReport summarizes any quirks applied to the ROM.
type NormalizationReport struct {
	Actions []string
}

// NormalizeSource adapts the source ROM to standard format or patch expectations.
func NormalizeSource(source []byte, expectedSourceCRC *uint32, noQuirks bool) ([]byte, NormalizationReport) {
	report := NormalizationReport{Actions: make([]string, 0)}
	if noQuirks {
		return source, report
	}

	cur := source

	// 1. N64 byte-order normalization
	if n64Fmt := n64.DetectEndianFormat(cur); n64Fmt == n64.FormatV64 {
		cur, _ = n64.ToZ64(cur)
		report.Actions = append(report.Actions, "converted N64 .v64 (byte-swapped) to native .z64")
	} else if n64Fmt == n64.FormatN64 {
		cur, _ = n64.ToZ64(cur)
		report.Actions = append(report.Actions, "converted N64 .n64 (little-endian) to native .z64")
	}

	// 2. Genesis SMD deinterleaving & word swapping
	if genesis.IsSMD(cur) {
		cur = genesis.DeinterleaveSMD(cur)
		report.Actions = append(report.Actions, "deinterleaved Sega Genesis Super Magic Drive (.smd) dump")
	}
	if genesis.IsWordSwapped(cur) {
		cur = genesis.SwapWords(cur)
		report.Actions = append(report.Actions, "byte-swapped little-endian Genesis dump to Motorola 68000 big-endian")
	}

	// 3. Smart header matching against expected CRC (SNES & WonderSwan)
	if expectedSourceCRC != nil {
		exp := *expectedSourceCRC
		currCRC := checksum.CRC32IEEE(cur)
		if currCRC != exp {
			// Try SNES adaptation
			if adapted, modified, matched := snes.AdaptForExpectedCRC(cur, exp); matched && modified {
				if len(adapted) < len(cur) {
					report.Actions = append(report.Actions, "stripped 512-byte SNES copier header to match patch CRC32")
				} else {
					report.Actions = append(report.Actions, "inserted 512-byte SNES copier header to match patch CRC32")
				}
				cur = adapted
			} else if adapted, modified, matched := wonderswan.AdaptForExpectedCRC(cur, exp); matched && modified {
				if len(adapted) < len(cur) {
					report.Actions = append(report.Actions, "stripped 512-byte WonderSwan dumper header to match patch CRC32")
				} else {
					report.Actions = append(report.Actions, "inserted 512-byte WonderSwan dumper header to match patch CRC32")
				}
				cur = adapted
			}
		}
	}

	return cur, report
}

// PostProcessTarget recalculates header checksums if applicable.
func PostProcessTarget(target []byte, noQuirks bool) ([]byte, NormalizationReport) {
	report := NormalizationReport{Actions: make([]string, 0)}
	if noQuirks {
		return target, report
	}

	// Game Boy / GBC header checksum
	if qchk.IsGameBoyROM(target) {
		if _, updated := qchk.FixGBHeaderChecksum(target); updated {
			report.Actions = append(report.Actions, "recalculated Game Boy / GBC header checksum at 0x014D")
		}
	}

	// GBA header checksum
	if qchk.IsGBAROM(target) {
		if _, updated := qchk.FixGBAHeaderChecksum(target); updated {
			report.Actions = append(report.Actions, "recalculated Game Boy Advance header checksum at 0x00BD")
		}
	}

	return target, report
}
