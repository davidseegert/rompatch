package engine

import (
	"github.com/peplow/rompatch/internal/formats/bps"
	"github.com/peplow/rompatch/internal/formats/bsdiff"
	"github.com/peplow/rompatch/internal/formats/disasm"
	"github.com/peplow/rompatch/internal/formats/dps"
	"github.com/peplow/rompatch/internal/formats/gdiff"
	"github.com/peplow/rompatch/internal/formats/hdiff"
	"github.com/peplow/rompatch/internal/formats/ips"
	"github.com/peplow/rompatch/internal/formats/ppf"
	"github.com/peplow/rompatch/internal/formats/rup"
	"github.com/peplow/rompatch/internal/formats/scene"
	"github.com/peplow/rompatch/internal/formats/ups"
	"github.com/peplow/rompatch/internal/formats/vintage"
	"github.com/peplow/rompatch/internal/formats/xdelta"
	"github.com/peplow/rompatch/internal/formats/xps"
	"github.com/peplow/rompatch/internal/quirks"
	"github.com/peplow/rompatch/pkg/patcher"
)

type creatorFunc struct {
	format patcher.Format
	fn     func(source, target []byte, opts patcher.CreateOptions) ([]byte, error)
}

func (c creatorFunc) Format() patcher.Format {
	return c.format
}

func (c creatorFunc) Create(source, target []byte, opts patcher.CreateOptions) ([]byte, error) {
	return c.fn(source, target, opts)
}

func init() {
	// Register IPS
	patcher.RegisterFormat(patcher.FormatHandler{
		Format:     patcher.FormatIPS,
		Name:       "ips",
		Extensions: []string{".ips"},
		MIMETypes:  []string{"application/x-ips"},
		Sniff: func(data []byte) bool {
			return len(data) >= 5 && string(data[:5]) == "PATCH" && !ips.SniffC(data)
		},
		Patcher: ips.New(),
		Creator: creatorFunc{format: patcher.FormatIPS, fn: ips.Create},
	})

	// Register BPS
	patcher.RegisterFormat(patcher.FormatHandler{
		Format:     patcher.FormatBPS,
		Name:       "bps",
		Extensions: []string{".bps"},
		MIMETypes:  []string{"application/x-bps"},
		Sniff: func(data []byte) bool {
			return len(data) >= 4 && string(data[:4]) == "BPS1"
		},
		Patcher: bps.New(),
		Creator: creatorFunc{format: patcher.FormatBPS, fn: bps.Create},
	})

	// Register UPS
	patcher.RegisterFormat(patcher.FormatHandler{
		Format:     patcher.FormatUPS,
		Name:       "ups",
		Extensions: []string{".ups"},
		MIMETypes:  []string{"application/x-ups"},
		Sniff: func(data []byte) bool {
			return len(data) >= 4 && string(data[:4]) == "UPS1"
		},
		Patcher: ups.New(),
		Creator: creatorFunc{format: patcher.FormatUPS, fn: ups.Create},
	})

	// Register XDelta / VCDIFF
	patcher.RegisterFormat(patcher.FormatHandler{
		Format:     patcher.FormatXDelta,
		Name:       "xdelta",
		Extensions: []string{".xdelta", ".vcdiff", ".delta"},
		MIMETypes:  []string{"application/x-vcdiff"},
		Sniff: func(data []byte) bool {
			return len(data) >= 3 && data[0] == 0xD6 && data[1] == 0xC3 && data[2] == 0xC4
		},
		Patcher: xdelta.New(),
		Creator: creatorFunc{format: patcher.FormatXDelta, fn: xdelta.Create},
	})

	// Register PPF
	patcher.RegisterFormat(patcher.FormatHandler{
		Format:     patcher.FormatPPF,
		Name:       "ppf",
		Extensions: []string{".ppf"},
		MIMETypes:  []string{"application/x-ppf"},
		Sniff: func(data []byte) bool {
			if len(data) >= 5 {
				m := string(data[:5])
				return m == "PPF10" || m == "PPF20" || m == "PPF30" || m == "PPF40"
			}
			return false
		},
		Patcher: ppf.New(),
		Creator: creatorFunc{format: patcher.FormatPPF, fn: ppf.Create},
	})

	// Register NINJA / RUP
	patcher.RegisterFormat(patcher.FormatHandler{
		Format:     patcher.FormatRUP,
		Name:       "rup",
		Extensions: []string{".rup", ".nin"},
		MIMETypes:  []string{"application/x-rup"},
		Sniff: func(data []byte) bool {
			if len(data) >= 6 {
				m := string(data[:6])
				return m == rup.MagicNINJA1 || m == rup.MagicNINJA2
			}
			return false
		},
		Patcher: rup.New(),
		Creator: creatorFunc{format: patcher.FormatRUP, fn: rup.Create},
	})

	// Register DPS
	patcher.RegisterFormat(patcher.FormatHandler{
		Format:     patcher.FormatDPS,
		Name:       "dps",
		Extensions: []string{".dps"},
		MIMETypes:  []string{"application/x-dps"},
		Sniff:      dps.Sniff,
		Patcher:    dps.New(),
		Creator:    creatorFunc{format: patcher.FormatDPS, fn: dps.Create},
	})

	// Register XPS
	patcher.RegisterFormat(patcher.FormatHandler{
		Format:     patcher.FormatXPS,
		Name:       "xps",
		Extensions: []string{".xps"},
		MIMETypes:  []string{"application/x-xps"},
		Sniff:      xps.Sniff,
		Patcher:    xps.New(),
		Creator:    creatorFunc{format: patcher.FormatXPS, fn: xps.Create},
	})

	// Register BSDIFF40
	patcher.RegisterFormat(patcher.FormatHandler{
		Format:     patcher.FormatBSDiff,
		Name:       "bsdiff",
		Extensions: []string{".bsdiff", ".bdf"},
		MIMETypes:  []string{"application/x-bsdiff"},
		Sniff:      bsdiff.Sniff,
		Patcher:    bsdiff.New(),
		Creator:    creatorFunc{format: patcher.FormatBSDiff, fn: bsdiff.Create},
	})

	// Register HDiffPatch
	patcher.RegisterFormat(patcher.FormatHandler{
		Format:     patcher.FormatHDiff,
		Name:       "hdiff",
		Extensions: []string{".hdiff"},
		MIMETypes:  []string{"application/x-hdiff"},
		Sniff:      hdiff.Sniff,
		Patcher:    hdiff.New(),
		Creator:    creatorFunc{format: patcher.FormatHDiff, fn: hdiff.Create},
	})

	// Register GDIFF
	patcher.RegisterFormat(patcher.FormatHandler{
		Format:     patcher.FormatGDiff,
		Name:       "gdiff",
		Extensions: []string{".gdiff"},
		MIMETypes:  []string{"application/x-gdiff"},
		Sniff:      gdiff.Sniff,
		Patcher:    gdiff.New(),
		Creator:    creatorFunc{format: patcher.FormatGDiff, fn: gdiff.Create},
	})

	// Register IPS32
	patcher.RegisterFormat(patcher.FormatHandler{
		Format:     patcher.FormatIPS32,
		Name:       "ips32",
		Extensions: []string{".ips32"},
		MIMETypes:  []string{"application/x-ips32"},
		Sniff:      ips.Sniff32,
		Patcher:    ips.New32(),
		Creator:    creatorFunc{format: patcher.FormatIPS32, fn: ips.Create32},
	})

	// Register IPS64
	patcher.RegisterFormat(patcher.FormatHandler{
		Format:     patcher.FormatIPS64,
		Name:       "ips64",
		Extensions: []string{".ips64"},
		MIMETypes:  []string{"application/x-ips64"},
		Sniff:      ips.Sniff64,
		Patcher:    ips.New64(),
		Creator:    creatorFunc{format: patcher.FormatIPS64, fn: ips.Create64},
	})

	// Register IPS-C
	patcher.RegisterFormat(patcher.FormatHandler{
		Format:     patcher.FormatIPSC,
		Name:       "ipsc",
		Extensions: []string{".ipsc"},
		MIMETypes:  []string{"application/x-ipsc"},
		Sniff:      ips.SniffC,
		Patcher:    ips.NewC(),
		Creator:    creatorFunc{format: patcher.FormatIPSC, fn: ips.CreateC},
	})

	// Register Legacy XDelta 1.x
	patcher.RegisterFormat(patcher.FormatHandler{
		Format:     patcher.FormatXDelta1,
		Name:       "xdelta1",
		Extensions: []string{".xdelta1"},
		MIMETypes:  []string{"application/x-xdelta1"},
		Sniff:      xdelta.Sniff1,
		Patcher:    xdelta.New1(),
		Creator:    creatorFunc{format: patcher.FormatXDelta1, fn: xdelta.Create1},
	})

	// Register ZDelta
	patcher.RegisterFormat(patcher.FormatHandler{
		Format:     patcher.FormatZDelta,
		Name:       "zdelta",
		Extensions: []string{".zdp", ".zdelta"},
		MIMETypes:  []string{"application/x-zdelta"},
		Sniff:      xdelta.SniffZDelta,
		Patcher:    xdelta.NewZDelta(),
		Creator:    creatorFunc{format: patcher.FormatZDelta, fn: xdelta.CreateZDelta},
	})

	// Register SBI (Subchannel Protection)
	patcher.RegisterFormat(patcher.FormatHandler{
		Format:     patcher.FormatSBI,
		Name:       "sbi",
		Extensions: []string{".sbi"},
		MIMETypes:  []string{"application/x-sbi"},
		Sniff:      ppf.SniffSBI,
		Patcher:    ppf.NewSBI(),
		Creator:    creatorFunc{format: patcher.FormatSBI, fn: ppf.CreateSBI},
	})

	// Register Amiga ADF
	patcher.RegisterFormat(patcher.FormatHandler{
		Format:     patcher.FormatADF,
		Name:       "adf",
		Extensions: []string{".adf", ".adfd"},
		MIMETypes:  []string{"application/x-amiga-disk"},
		Sniff:      vintage.SniffADF,
		Patcher:    vintage.NewADF(),
		Creator:    creatorFunc{format: patcher.FormatADF, fn: vintage.CreateADF},
	})

	// Register C64 D64
	patcher.RegisterFormat(patcher.FormatHandler{
		Format:     patcher.FormatD64,
		Name:       "d64",
		Extensions: []string{".d64", ".d64d"},
		MIMETypes:  []string{"application/x-d64"},
		Sniff:      vintage.SniffD64,
		Patcher:    vintage.NewD64(),
		Creator:    creatorFunc{format: patcher.FormatD64, fn: vintage.CreateD64},
	})

	// Register PC-98/X68000 FDI
	patcher.RegisterFormat(patcher.FormatHandler{
		Format:     patcher.FormatFDI,
		Name:       "fdi",
		Extensions: []string{".fdi", ".hdi", ".fdid"},
		MIMETypes:  []string{"application/x-fdi"},
		Sniff:      vintage.SniffFDI,
		Patcher:    vintage.NewFDI(),
		Creator:    creatorFunc{format: patcher.FormatFDI, fn: vintage.CreateFDI},
	})

	// Register EBP (EarthBound PK Hack)
	patcher.RegisterFormat(patcher.FormatHandler{
		Format:     patcher.FormatEBP,
		Name:       "ebp",
		Extensions: []string{".ebp"},
		MIMETypes:  []string{"application/x-ebp"},
		Sniff:      scene.SniffEBP,
		Patcher:    scene.NewEBP(),
		Creator:    creatorFunc{format: patcher.FormatEBP, fn: scene.CreateEBP},
	})

	// Register MAME CHD
	patcher.RegisterFormat(patcher.FormatHandler{
		Format:     patcher.FormatCHD,
		Name:       "chd",
		Extensions: []string{".chd"},
		MIMETypes:  []string{"application/x-chd"},
		Sniff:      scene.SniffCHD,
		Patcher:    scene.NewCHD(),
		Creator:    creatorFunc{format: patcher.FormatCHD, fn: scene.CreateCHD},
	})

	// Register Disassembly / ASM
	patcher.RegisterFormat(patcher.FormatHandler{
		Format:     patcher.FormatDisasm,
		Name:       "disasm",
		Extensions: []string{".asmdiff", ".disasm"},
		MIMETypes:  []string{"application/x-asmdiff"},
		Sniff:      disasm.SniffDisasm,
		Patcher:    disasm.NewDisasm(),
		Creator:    creatorFunc{format: patcher.FormatDisasm, fn: disasm.CreateDisasm},
	})
}

// GetPatcher returns the Patcher implementation for the given format from registry.
func GetPatcher(format patcher.Format) (patcher.Patcher, error) {
	return patcher.GetPatcher(format)
}

// ResolveFormat determines the format from forceFormat, patchData, or file extension.
func ResolveFormat(forceFormat string, patchData []byte, patchPath string) (patcher.Format, error) {
	return patcher.ResolveFormat(forceFormat, patchData, patchPath)
}

// ApplyResult contains the patched output and information on normalization actions.
type ApplyResult struct {
	Target       []byte
	Format       patcher.Format
	Info         *patcher.PatchInfo
	SourceQuirks quirks.NormalizationReport
	TargetQuirks quirks.NormalizationReport
}

// Apply executes the complete patching pipeline: format resolution, source normalization, patching, and post-processing.
func Apply(source, patchData []byte, patchPath string, forceFormat string, opts patcher.ApplyOptions) (*ApplyResult, error) {
	fmtType, err := ResolveFormat(forceFormat, patchData, patchPath)
	if err != nil {
		return nil, err
	}

	p, err := GetPatcher(fmtType)
	if err != nil {
		return nil, err
	}

	info, err := p.Info(patchData)
	if err != nil {
		return nil, err
	}

	var expectedCRC *uint32
	if info != nil {
		expectedCRC = info.SourceCRC32
	}

	normalizedSource, srcReport := quirks.NormalizeSource(source, expectedCRC, opts.NoQuirks)

	target, err := p.Apply(normalizedSource, patchData, opts)
	if err != nil {
		return nil, err
	}

	finalTarget, tgtReport := quirks.PostProcessTarget(target, opts.NoQuirks)

	return &ApplyResult{
		Target:       finalTarget,
		Format:       fmtType,
		Info:         info,
		SourceQuirks: srcReport,
		TargetQuirks: tgtReport,
	}, nil
}

// Create generates a patch of the requested format from source and target buffers.
func Create(source, target []byte, patchPath string, forceFormat string, opts patcher.CreateOptions) ([]byte, patcher.Format, error) {
	var fmtType patcher.Format

	if forceFormat != "" {
		resolved, err := patcher.ResolveFormat(forceFormat, nil, "")
		if err != nil {
			return nil, patcher.FormatUnknown, err
		}
		fmtType = resolved
	} else if patchPath != "" {
		resolved, err := patcher.ResolveFormat("", nil, patchPath)
		if err == nil {
			fmtType = resolved
		} else {
			fmtType = patcher.FormatBPS
		}
	} else {
		fmtType = patcher.FormatBPS
	}

	creator, err := patcher.GetCreator(fmtType)
	if err != nil {
		return nil, patcher.FormatUnknown, err
	}

	patchData, err := creator.Create(source, target, opts)
	return patchData, fmtType, err
}
