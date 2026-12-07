package patcher

import (
	"errors"
	"fmt"
)

// Format represents a supported patch format.
type Format string

const (
	FormatUnknown Format = "unknown"
	FormatIPS     Format = "ips"
	FormatBPS     Format = "bps"
	FormatUPS     Format = "ups"
	FormatXDelta  Format = "xdelta"
	FormatPPF     Format = "ppf"
	FormatRUP     Format = "rup"
	FormatDPS     Format = "dps"
	FormatXPS     Format = "xps"
	FormatBSDiff  Format = "bsdiff"
	FormatHDiff   Format = "hdiff"
	FormatGDiff   Format = "gdiff"
	FormatIPS32   Format = "ips32"
	FormatIPS64   Format = "ips64"
	FormatIPSC    Format = "ipsc"
	FormatXDelta1 Format = "xdelta1"
	FormatZDelta  Format = "zdelta"
	FormatSBI     Format = "sbi"
	FormatADF     Format = "adf"
	FormatD64     Format = "d64"
	FormatFDI     Format = "fdi"
	FormatEBP     Format = "ebp"
	FormatCHD     Format = "chd"
	FormatDisasm  Format = "disasm"
)

// Standard error types for determining exit codes.
var (
	ErrChecksumMismatch = errors.New("checksum mismatch")
	ErrInvalidPatch     = errors.New("invalid or corrupt patch")
	ErrUnsupported      = errors.New("unsupported patch format")
)

// ChecksumMismatchError provides details about source/target checksum errors.
type ChecksumMismatchError struct {
	Type     string // "source" or "target"
	Expected uint32
	Actual   uint32
}

func (e *ChecksumMismatchError) Error() string {
	return fmt.Sprintf("%s checksum mismatch: expected 0x%08X, got 0x%08X", e.Type, e.Expected, e.Actual)
}

func (e *ChecksumMismatchError) Unwrap() error {
	return ErrChecksumMismatch
}

// InvalidPatchError provides details when a patch structure is corrupt or invalid.
type InvalidPatchError struct {
	Reason string
}

func (e *InvalidPatchError) Error() string {
	return fmt.Sprintf("corrupt or invalid patch: %s", e.Reason)
}

func (e *InvalidPatchError) Unwrap() error {
	return ErrInvalidPatch
}

// PatchInfo represents metadata and details extracted from a patch file.
type PatchInfo struct {
	Format      Format
	Description string
	SourceSize  *uint64
	TargetSize  *uint64
	SourceCRC32 *uint32
	TargetCRC32 *uint32
	PatchCRC32  *uint32
	Metadata    string
	Extra       map[string]any
}

// ApplyOptions configures the patch application behavior.
type ApplyOptions struct {
	Force    bool // Proceed even if source checksum mismatches
	NoQuirks bool // Disable automatic ROM quirk normalizers
}

// CreateOptions configures patch creation behavior.
type CreateOptions struct {
	Description string
	Extra       map[string]any
}

// Patcher defines the interface for applying and inspecting patches.
type Patcher interface {
	Format() Format
	Apply(source []byte, patchData []byte, opts ApplyOptions) ([]byte, error)
	Info(patchData []byte) (*PatchInfo, error)
}

// Creator defines the interface for creating new patches.
type Creator interface {
	Format() Format
	Create(source, target []byte, opts CreateOptions) ([]byte, error)
}

// DetectFormat inspects the patch magic header bytes to determine format.
func DetectFormat(patchData []byte) Format {
	if len(patchData) >= 5 && string(patchData[:5]) == "PATCH" {
		// Distinguish IPS vs IPS-C
		if sniffed := SniffFormat(patchData); sniffed == FormatIPSC {
			return FormatIPSC
		}
		return FormatIPS
	}
	if len(patchData) >= 5 && string(patchData[:5]) == "IPS32" {
		return FormatIPS32
	}
	if len(patchData) >= 5 && string(patchData[:5]) == "IPS64" {
		return FormatIPS64
	}
	if len(patchData) >= 4 && string(patchData[:4]) == "BPS1" {
		return FormatBPS
	}
	if len(patchData) >= 4 && string(patchData[:4]) == "UPS1" {
		return FormatUPS
	}
	if len(patchData) >= 3 && patchData[0] == 0xD6 && patchData[1] == 0xC3 && patchData[2] == 0xC4 {
		return FormatXDelta
	}
	if len(patchData) >= 5 {
		magic5 := string(patchData[:5])
		if magic5 == "PPF10" || magic5 == "PPF20" || magic5 == "PPF30" || magic5 == "PPF40" {
			return FormatPPF
		}
	}
	if sniffed := SniffFormat(patchData); sniffed != FormatUnknown {
		return sniffed
	}
	return FormatUnknown
}
