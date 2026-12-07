package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/peplow/rompatch/internal/checksum"
	"github.com/peplow/rompatch/internal/engine"
	"github.com/peplow/rompatch/internal/fsutil"
	"github.com/peplow/rompatch/pkg/patcher"
)

var (
	flagOutput   string
	flagForce    bool
	flagFormat   string
	flagNoQuirks bool
	flagDryRun   bool
	flagInPlace  bool
)

func main() {
	rootCmd := &cobra.Command{
		Use:   "rompatch",
		Short: "Multi-Format Retro ROM Patching CLI Tool",
		Long: `rompatch is a high-performance, cross-platform CLI tool for applying and creating
binary patches for retro console ROMs across all major formats.

Supported Formats:
  - IPS       : International Patching System (standard, RLE, and truncation)
  - BPS       : Binary Patching System by Byuu/Near (delta & linear compression)
  - UPS       : Universal Patching System (XOR byte-delta streaming)
  - xdelta    : RFC 3284 / VCDIFF delta format
  - PPF       : PlayStation Patch Format (v1.0, v2.0, v3.0, v4.0 with LBA & CD-ROM EDC/ECC fix)
  - NINJA/RUP : NINJA v1.0 and v2.0 ROM Update Patch (.rup, .nin) with N64 endian conversion
  - DPS       : Dual Patching System (.dps) legacy translation format
  - XPS       : DeHackEd / SNES Extended Patch System (.xps) with copier header handling
  - BSDIFF4   : High-efficiency bzip2 binary differential format (.bsdiff, .bdf)
  - HDiff     : HDiffPatch sliding-window compression format (.hdiff)
  - GDIFF     : W3C standard generic byte-code diff format (.gdiff)
  - IPS32/64  : Extended 32-bit and 64-bit IPS formats bypassing 16MB limit (.ips32, .ips64)
  - IPS-C     : Integrity-verified IPS with CRC32 trailer (.ipsc)
  - xdelta 1.x: Legacy pre-RFC 3284 delta format (.xdelta1)
  - Zdelta    : RFC 3284 variant using zlib sliding dictionaries (.zdp)
  - SBI       : CD-ROM subchannel protection diffs for LibCrypt (.sbi)
  - Amiga ADF : Sector/track-based differential patching for Amiga floppy images (.adf)
  - C64 D64   : 1541 disk sector delta patcher with BAM recalculation (.d64)
  - PC-98/X68 : FDI/HDI geometry-aware disk diffs (.fdi, .hdi)
  - EBP       : EarthBound PK Hack expanded SNES ROM patcher (.ebp)
  - CHD       : MAME CHD V3/V4/V5 parent-clone differential hunks (.chd)
  - Disasm    : Assembly-aware relocation differencer for M68k and MIPS (.asmdiff)

Direct Archive Reading:
  - Seamlessly read ROMs or patches directly from .zip and .tar.gz archives in memory
  - Syntax: archive.zip or archive.zip#specific_file.ext

Built-in Console Quirk Normalizers:
  - SNES: Automatically detects 512-byte copier headers and adapts to patch requirements
  - WonderSwan: Detects 512-byte dumper headers and normalizes alignment
  - Sega Genesis: Deinterleaves Super Magic Drive (.smd) dumps and word-swaps byte orders
  - Nintendo 64: Detects and normalizes byte-swapped (.v64) and little-endian (.n64) to .z64
  - Game Boy / GBA: Recalculates cartridge complement header checksums post-patch
  - Optical Media: Automatic EDC/ECC 2352-byte sector recalculation for PS1 and Saturn images
  - Amiga / C64: Bootblock and BAM allocation map verification and recalculation`,
		Example: `  # Apply a BPS patch to an SNES ROM (auto-detects copier header removal)
  rompatch apply patch.bps game.sfc

  # Apply a patch directly from a ZIP archive
  rompatch apply archive.zip#translation.bps rom.zip#game.sfc -o out.sfc

  # Apply an IPS patch with explicit output destination
  rompatch apply translation.ips game.ws -o english.ws

  # Inspect metadata and checksums of any patch file
  rompatch info hack.bps

  # Verify compatibility in memory without writing to disk
  rompatch verify patch.bps game.sfc

  # Create a patch from two ROMs
  rompatch create original.sfc modified.sfc patch.bps`,
		SilenceUsage: true,
		Run: func(cmd *cobra.Command, args []string) {
			_ = cmd.Help()
		},
	}

	rootCmd.PersistentFlags().StringVarP(&flagOutput, "output", "o", "", "explicit destination file path")
	rootCmd.PersistentFlags().BoolVarP(&flagForce, "force", "f", false, "ignore source checksum mismatches and proceed anyway")
	rootCmd.PersistentFlags().StringVar(&flagFormat, "format", "", "force specific patch format (ips, bps, ups, xdelta, ppf, rup, dps, xps, bsdiff, hdiff, gdiff, ips32, ips64, ipsc, xdelta1, zdelta, sbi, adf, d64, fdi, ebp, chd, disasm)")
	rootCmd.PersistentFlags().BoolVar(&flagNoQuirks, "no-quirks", false, "disable automatic console-specific header/endian normalization")
	rootCmd.PersistentFlags().BoolVar(&flagDryRun, "dry-run", false, "execute patching in-memory and report verification without disk writes")
	rootCmd.PersistentFlags().BoolVar(&flagInPlace, "in-place", false, "allow overwriting source file in-place")

	rootCmd.AddCommand(newApplyCmd())
	rootCmd.AddCommand(newCreateCmd())
	rootCmd.AddCommand(newInfoCmd())
	rootCmd.AddCommand(newVerifyCmd())
	rootCmd.AddCommand(newHashCmd())

	if err := rootCmd.Execute(); err != nil {
		code := resolveExitCode(err)
		os.Exit(code)
	}
}

func resolveExitCode(err error) int {
	if errors.Is(err, patcher.ErrChecksumMismatch) {
		return 2
	}
	if errors.Is(err, patcher.ErrInvalidPatch) {
		return 3
	}
	return 1
}

func newApplyCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "apply <patch> <source> [output]",
		Short: "Apply a patch to a source ROM",
		Long: `Apply a binary patch to a source ROM and write the modified output.

Automatic Quirk Handling:
  - If the patch expects an unheadered SNES/WonderSwan ROM but the source has a 512-byte header, the header is stripped automatically.
  - If the patch expects a headered ROM but the source is unheadered, a 512-byte header is prepended automatically.
  - Sega Genesis Super Magic Drive (.smd) dumps are deinterleaved into raw binary (.bin).
  - Nintendo 64 dumps in .v64 (byte-swapped) or .n64 (little-endian) are normalized to native .z64.
  - Cartridge header checksums (Game Boy 0x014D and GBA 0x00BD) are recalculated automatically.

Atomic Safety:
  - Writes to a sibling temporary file (.output.tmp) and renames on completion.
  - Refuses to overwrite the source file in-place unless --in-place is specified.`,
		Example: `  # Apply BPS patch (defaults output to game.patched.sfc)
  rompatch apply translation.bps game.sfc

  # Apply IPS patch with explicit output filename
  rompatch apply hack.ips game.smc hack.sfc

  # Apply patch in-place to the source file
  rompatch apply --in-place patch.bps game.sfc

  # Dry-run patch in memory to test compatibility without disk writes
  rompatch apply --dry-run patch.bps game.sfc

  # Bypass source checksum check
  rompatch apply --force patch.bps game.sfc`,
		Args: cobra.RangeArgs(2, 3),
		RunE: func(cmd *cobra.Command, args []string) error {
			patchPath := args[0]
			sourcePath := args[1]

			outputPath := flagOutput
			if len(args) == 3 {
				outputPath = args[2]
			}
			if outputPath == "" && !flagDryRun {
				ext := filepath.Ext(sourcePath)
				base := strings.TrimSuffix(sourcePath, ext)
				outputPath = fmt.Sprintf("%s.patched%s", base, ext)
			}

			if !flagDryRun {
				if err := fsutil.CheckInPlaceOverwrite(sourcePath, outputPath, flagInPlace); err != nil {
					return err
				}
			}

			patchData, _, err := fsutil.ReadFileOrArchive(patchPath)
			if err != nil {
				return fmt.Errorf("failed to read patch file: %w", err)
			}

			sourceData, _, err := fsutil.ReadFileOrArchive(sourcePath)
			if err != nil {
				return fmt.Errorf("failed to read source ROM: %w", err)
			}

			opts := patcher.ApplyOptions{
				Force:    flagForce,
				NoQuirks: flagNoQuirks,
			}

			res, err := engine.Apply(sourceData, patchData, patchPath, flagFormat, opts)
			if err != nil {
				return err
			}

			if !flagDryRun {
				if err := fsutil.WriteFileAtomic(outputPath, res.Target); err != nil {
					return fmt.Errorf("failed to write patched ROM: %w", err)
				}
			}

			targetSums := checksum.CalculateAll(res.Target)

			fmt.Println("=== Patch Applied Successfully ===")
			fmt.Printf("Format:       %s\n", strings.ToUpper(string(res.Format)))
			fmt.Printf("Source ROM:   %s\n", sourcePath)
			if flagDryRun {
				fmt.Printf("Status:       Dry run (in-memory verification successful)\n")
			} else {
				fmt.Printf("Output ROM:   %s\n", outputPath)
			}
			fmt.Printf("Output Size:    %d bytes\n", len(res.Target))
			fmt.Printf("Output CRC32:   0x%08X\n", targetSums.CRC32)
			fmt.Printf("Output MD5:     %s\n", targetSums.MD5)
			fmt.Printf("Output SHA-1:   %s\n", targetSums.SHA1)
			fmt.Printf("Output SHA-256: %s\n", targetSums.SHA256)

			if len(res.SourceQuirks.Actions) > 0 {
				fmt.Println("\nSource Normalizations:")
				for _, a := range res.SourceQuirks.Actions {
					fmt.Printf("  - %s\n", a)
				}
			}
			if len(res.TargetQuirks.Actions) > 0 {
				fmt.Println("\nTarget Normalizations:")
				for _, a := range res.TargetQuirks.Actions {
					fmt.Printf("  - %s\n", a)
				}
			}

			return nil
		},
	}
}

func newCreateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "create <source> <target> <patch>",
		Short: "Generate a patch from two ROMs",
		Long: `Generate a binary patch from an original source ROM and a modified target ROM.
The patch format is automatically inferred from the patch file extension
(.bps, .ips, .ups, .xdelta, .ppf) or can be explicitly forced with the --format flag.`,
		Example: `  # Create a modern BPS patch (recommended for SNES, GBA, etc.)
  rompatch create clean.sfc hacked.sfc patch.bps

  # Create an IPS patch (for legacy systems / 16MB or smaller)
  rompatch create base.rom modded.rom patch.ips

  # Create an xdelta / VCDIFF patch
  rompatch create original.bin updated.bin patch.xdelta

  # Create a PlayStation Patch Format (PPF v3.0) patch
  rompatch create original.bin translated.bin patch.ppf`,
		Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			sourcePath := args[0]
			targetPath := args[1]
			patchPath := args[2]

			sourceData, _, err := fsutil.ReadFileOrArchive(sourcePath)
			if err != nil {
				return fmt.Errorf("failed to read source ROM: %w", err)
			}

			targetData, _, err := fsutil.ReadFileOrArchive(targetPath)
			if err != nil {
				return fmt.Errorf("failed to read target ROM: %w", err)
			}

			opts := patcher.CreateOptions{
				Description: fmt.Sprintf("Created with rompatch from %s to %s", filepath.Base(sourcePath), filepath.Base(targetPath)),
			}

			patchBytes, fmtType, err := engine.Create(sourceData, targetData, patchPath, flagFormat, opts)
			if err != nil {
				return fmt.Errorf("failed to create patch: %w", err)
			}

			if !flagDryRun {
				if err := fsutil.WriteFileAtomic(patchPath, patchBytes); err != nil {
					return fmt.Errorf("failed to write patch file: %w", err)
				}
			}

			srcCRC := checksum.CRC32IEEE(sourceData)
			tgtCRC := checksum.CRC32IEEE(targetData)
			patchSums := checksum.CalculateAll(patchBytes)

			fmt.Println("=== Patch Created Successfully ===")
			fmt.Printf("Format:       %s\n", strings.ToUpper(string(fmtType)))
			fmt.Printf("Source ROM:   %s (0x%08X)\n", sourcePath, srcCRC)
			fmt.Printf("Target ROM:   %s (0x%08X)\n", targetPath, tgtCRC)
			if flagDryRun {
				fmt.Printf("Status:       Dry run (patch generated in-memory)\n")
			} else {
				fmt.Printf("Patch File:   %s\n", patchPath)
			}
			fmt.Printf("Patch Size:    %d bytes\n", len(patchBytes))
			fmt.Printf("Patch CRC32:   0x%08X\n", patchSums.CRC32)
			fmt.Printf("Patch MD5:     %s\n", patchSums.MD5)
			fmt.Printf("Patch SHA-1:   %s\n", patchSums.SHA1)
			fmt.Printf("Patch SHA-256: %s\n", patchSums.SHA256)

			return nil
		},
	}
}

func newInfoCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "info <patch>",
		Short: "Inspect metadata, format, target checksums, and size requirements",
		Long: `Inspect a patch file and display its format, target checksums, expected sizes,
internal metadata, and structural records.`,
		Example: `  # Inspect any patch format
  rompatch info patch.bps
  rompatch info hack.ips
  rompatch info update.xdelta`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			patchPath := args[0]
			patchData, _, err := fsutil.ReadFileOrArchive(patchPath)
			if err != nil {
				return fmt.Errorf("failed to read patch file: %w", err)
			}

			fmtType, err := engine.ResolveFormat(flagFormat, patchData, patchPath)
			if err != nil {
				return err
			}

			p, err := engine.GetPatcher(fmtType)
			if err != nil {
				return err
			}

			info, err := p.Info(patchData)
			if err != nil {
				return err
			}

			sums := checksum.CalculateAll(patchData)

			fmt.Println("=== Patch Information ===")
			fmt.Printf("File:           %s\n", patchPath)
			fmt.Printf("Format:         %s\n", strings.ToUpper(string(info.Format)))
			fmt.Printf("Patch Size:     %d bytes\n", len(patchData))
			fmt.Printf("Patch CRC32:    0x%08X\n", sums.CRC32)
			fmt.Printf("Patch MD5:      %s\n", sums.MD5)
			fmt.Printf("Patch SHA-1:    %s\n", sums.SHA1)
			fmt.Printf("Patch SHA-256:  %s\n", sums.SHA256)

			if info.Description != "" {
				fmt.Printf("Description:    %s\n", info.Description)
			}
			if info.SourceSize != nil {
				fmt.Printf("Expected Src:   %d bytes\n", *info.SourceSize)
			}
			if info.SourceCRC32 != nil {
				fmt.Printf("Expected Src CRC: 0x%08X\n", *info.SourceCRC32)
			}
			if info.TargetSize != nil {
				fmt.Printf("Target Size:    %d bytes\n", *info.TargetSize)
			}
			if info.TargetCRC32 != nil {
				fmt.Printf("Target CRC:     0x%08X\n", *info.TargetCRC32)
			}
			if info.Metadata != "" {
				fmt.Printf("Metadata:\n%s\n", info.Metadata)
			}
			if len(info.Extra) > 0 {
				fmt.Println("Details:")
				for k, v := range info.Extra {
					fmt.Printf("  %s: %v\n", k, v)
				}
			}

			return nil
		},
	}
}

func newVerifyCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "verify <patch> <source>",
		Short: "Validate compatibility without writing output",
		Long: `Validate compatibility between a patch and a source ROM entirely in memory.
Reports expected target checksums and any console quirks or header adjustments needed,
without writing any files to disk.`,
		Example: `  # Verify whether source ROM is compatible with the patch
  rompatch verify patch.bps game.sfc

  # Verify with forced bypass of checksum check
  rompatch verify --force patch.bps game.sfc`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			patchPath := args[0]
			sourcePath := args[1]

			patchData, _, err := fsutil.ReadFileOrArchive(patchPath)
			if err != nil {
				return fmt.Errorf("failed to read patch file: %w", err)
			}

			sourceData, _, err := fsutil.ReadFileOrArchive(sourcePath)
			if err != nil {
				return fmt.Errorf("failed to read source ROM: %w", err)
			}

			opts := patcher.ApplyOptions{
				Force:    flagForce,
				NoQuirks: flagNoQuirks,
			}

			res, err := engine.Apply(sourceData, patchData, patchPath, flagFormat, opts)
			if err != nil {
				return err
			}

			sums := checksum.CalculateAll(res.Target)

			fmt.Println("=== Verification Passed ===")
			fmt.Printf("Format:       %s\n", strings.ToUpper(string(res.Format)))
			fmt.Printf("Source ROM:   %s (Compatible)\n", sourcePath)
			fmt.Printf("Target Size:    %d bytes\n", len(res.Target))
			fmt.Printf("Target CRC32:   0x%08X\n", sums.CRC32)
			fmt.Printf("Target MD5:     %s\n", sums.MD5)
			fmt.Printf("Target SHA-1:   %s\n", sums.SHA1)
			fmt.Printf("Target SHA-256: %s\n", sums.SHA256)

			if len(res.SourceQuirks.Actions) > 0 {
				fmt.Println("\nSource Normalizations Required:")
				for _, a := range res.SourceQuirks.Actions {
					fmt.Printf("  - %s\n", a)
				}
			}

			return nil
		},
	}
}

func newHashCmd() *cobra.Command {
	var flagCRC32Only bool
	var flagMD5Only bool
	var flagSHA1Only bool
	var flagSHA256Only bool

	cmd := &cobra.Command{
		Use:     "hash <file> [files...]",
		Aliases: []string{"checksum", "checksums"},
		Short:   "Compute and display CRC32, MD5, SHA-1, and SHA-256 hashes",
		Long: `Compute and display cryptographic and verification hashes (CRC32, MD5, SHA-1, SHA-256)
for one or more files or ROMs. Supports transparent reading from archives (.zip, .tar.gz).

Also automatically detects console-specific copier headers (such as SNES 512-byte headers)
and displays both raw and headerless checksums.`,
		Example: `  # Print all hashes for a ROM file
  rompatch hash game.sfc

  # Print hashes for multiple files
  rompatch hash rom1.sfc rom2.z64 patch.bps

  # Print hash directly from an archive
  rompatch hash archive.zip#game.sfc

  # Output only SHA-256 (useful for scripts)
  rompatch hash --sha256 game.sfc

  # Output only CRC32
  rompatch hash --crc32 game.sfc`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			for i, filePath := range args {
				data, name, err := fsutil.ReadFileOrArchive(filePath)
				if err != nil {
					return fmt.Errorf("failed to read %s: %w", filePath, err)
				}

				sums := checksum.CalculateAll(data)

				// Script-friendly single hash flags
				if flagCRC32Only {
					fmt.Printf("%08X\n", sums.CRC32)
					continue
				}
				if flagMD5Only {
					fmt.Println(sums.MD5)
					continue
				}
				if flagSHA1Only {
					fmt.Println(sums.SHA1)
					continue
				}
				if flagSHA256Only {
					fmt.Println(sums.SHA256)
					continue
				}

				if i > 0 {
					fmt.Println()
				}
				fmt.Printf("File:       %s\n", filePath)
				if name != filepath.Base(filePath) {
					fmt.Printf("Member:     %s\n", name)
				}
				fmt.Printf("Size:       %d bytes\n", len(data))
				fmt.Printf("CRC32:      0x%08X\n", sums.CRC32)
				fmt.Printf("MD5:        %s\n", sums.MD5)
				fmt.Printf("SHA-1:      %s\n", sums.SHA1)
				fmt.Printf("SHA-256:    %s\n", sums.SHA256)

				// Header inspection for retro console ROMs
				if len(data) > 512 && len(data)%1024 == 512 {
					headerless := data[512:]
					hSums := checksum.CalculateAll(headerless)
					fmt.Printf("Copier:     512-byte header detected (clean ROM %d bytes)\n", len(headerless))
					fmt.Printf("  No-Header CRC32:   0x%08X\n", hSums.CRC32)
					fmt.Printf("  No-Header MD5:     %s\n", hSums.MD5)
					fmt.Printf("  No-Header SHA-1:   %s\n", hSums.SHA1)
					fmt.Printf("  No-Header SHA-256: %s\n", hSums.SHA256)
				}
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&flagCRC32Only, "crc32", false, "output only the CRC32 checksum")
	cmd.Flags().BoolVar(&flagMD5Only, "md5", false, "output only the MD5 hash")
	cmd.Flags().BoolVar(&flagSHA1Only, "sha1", false, "output only the SHA-1 hash")
	cmd.Flags().BoolVar(&flagSHA256Only, "sha256", false, "output only the SHA-256 hash")

	return cmd
}
