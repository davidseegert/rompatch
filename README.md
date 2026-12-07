# rompatch

A fast, cross-platform CLI tool written in Go for applying and creating binary patches for retro console ROMs across all major formats, featuring built-in normalizers for console-specific quirks (copier headers, byte-swapping, and interleaving).

> **Disclaimer**
>
> This is a vibecoded hobby project, built primarily for personal use and shared as-is. It has **not** been professionally reviewed, audited, or formally tested for correctness or safety. Use at your own risk and **always keep backups** of your ROMs and disk images before patching. No warranty of any kind is provided.

---

## Features

- **Multi-Format Support**:
  - **IPS**: International Patching System (standard records, RLE compression, 16MB limit check, truncation).
  - **BPS**: Binary Patching System by Byuu/Near (full delta & linear compression, all 4 actions, CRC32 checks).
  - **UPS**: Universal Patching System (XOR byte-delta streaming, trailer CRC32 validations).
  - **xdelta / VCDIFF**: RFC 3284 compliant decoding & encoding with pure Go support.
  - **PPF**: PlayStation Patch Format (v1.0, v2.0, v3.0, and v4.0 with undo-data and LBA sector addressing).
  - **NINJA / RUP**: NINJA v1.0 and v2.0 ROM Update Patch (`.rup`, `.nin`) with MD5 checks, XOR records, and N64 auto-endian conversion.
  - **DPS**: Dual Patching System (`.dps`) for legacy translations.
  - **XPS**: DeHackEd / SNES Extended Patch System (`.xps`) with copier header flags.
  - **BSDIFF4**: High-efficiency bzip2 binary differential format (`.bsdiff`, `.bdf`) with 64-bit offsets.
  - **HDiff**: HDiffPatch streaming sliding-window format (`.hdiff`).
  - **GDIFF**: W3C standard generic byte-code diff format (`.gdiff`).
  - **IPS32 / IPS64**: Extended 32-bit and 64-bit IPS formats bypassing the 16MB limit for arcade and N64 ROMs (`.ips32`, `.ips64`).
  - **IPS-C**: IPS with CRC32 trailer enforcing source/target checksum verification (`.ipsc`).
  - **xdelta 1.x**: Legacy pre-RFC 3284 backward-compatible translation patch format (`.xdelta1`).
  - **Zdelta**: RFC 3284 delta format utilizing zlib Huffman coding and sliding dictionaries (`.zdp`).
  - **SBI**: CD-ROM LibCrypt Q-subchannel protection data injection (`.sbi`).
  - **Amiga ADF**: 80-cylinder track/sector differential patcher with automatic bootblock checksum recalculation (`.adf`, `.adfd`).
  - **Commodore 64 D64**: 1541 disk track/sector patcher with automatic BAM (Block Availability Map) recalculation (`.d64`).
  - **PC-98 & X68000**: FDI/HDI geometry-aware disk diffs (`.fdi`, `.hdi`).
  - **EBP**: EarthBound PK Hack expanded 32/48 Mbit SNES ROM patcher (`.ebp`).
  - **MAME CHD**: Parent-clone differential hunks for MAME CHD images (V3/V4/V5) (`.chd`).
  - **Assembly-Aware Differencer**: Relocation-aware pointer scanning and delta patching for M68k and MIPS binaries (`.asmdiff`).
- **Direct Archive Extraction**:
  - Read source ROMs or patches directly from `.zip` and `.tar.gz` containers in-memory without unpacking to disk.
  - Syntax: `archive.zip` or `archive.zip#inner_file.ext`.
- **Console Quirks & Optical Media Enhancements**:
  - **SNES**: Auto-detects 512-byte copier headers (`len % 1024 == 512`) and dynamically strips or adds them to match patch CRC32 requirements.
  - **WonderSwan / WSC**: Detects and adapts 512-byte dumper headers.
  - **Sega Mega Drive / Genesis**: Detects Super Magic Drive (`.smd`) dumps, deinterleaves 16KB blocks into raw binary (`.bin`), and converts word-swapped Motorola 68000 byte orders.
  - **Nintendo 64**: Detects and converts `.v64` (byte-swapped) and `.n64` (little-endian) dumps to native `.z64` big-endian.
  - **Header Checksum Recalculation**: Automatically recalculates Game Boy/GBC (`0x014D`) and GBA (`0x00BD`) complement checksums post-patching.
  - **CD-ROM EDC/ECC Fixup**: Automatically recalculates standard 32-bit EDC checksums and Reed-Solomon P/Q parity for modified 2352-byte PS1/Saturn Mode 1 and Mode 2 Form 1 CD-ROM sectors.
  - **Vintage Disks**: Amiga bootblock checksum fixup and Commodore 64 BAM bitmap recalculation.
- **Modern Console & Disc Containers**:
  - **Nintendo Switch**: Atmosphère LayeredFS memory-offset `.ips` patch application to NSO/NRO executables with auto-offset recalculation.
  - **Nintendo 3DS**: Luma3DS `code.ips` / `code.bin` ExeFS differential patching.
  - **PlayStation**: Decrypted `eboot.bin` delta patching and `PARAM.SFO` metadata key/value updates.
  - **Multi-Bin CUE**: Parses `.cue` sheets (pregap/postgap/indices) and merges split track files into single images.
  - **Compressed Disc Formats**: Streaming decompression and recompression for PSP CSO and PS1-on-PSP PBP containers.
- **Arcade EPROM Management**:
  - 16-bit (Even/Odd) and 32-bit (4-way) EPROM splitters and joiners.
  - Nibble swapping, bit inversions, and layout-based auto-splitting back into MAME ROM zip parts.
- **Database Auto-Matching & Diagnostics**:
  - Integrated Logiqx XML DAT engine (No-Intro, Redump, TOSEC).
  - Clear user diagnosis when providing the wrong ROM revision for a patch.
- **WebAssembly & Security**:
  - Zero-dependency client-side WebAssembly export (`make wasm` -> `bin/rompatch.wasm`).
  - Native fuzz testing suite (`go test -fuzz`) and Zip Slip directory traversal defenses.
- **Safety**:
  - Atomic file writes using sibling temporary files (`.output.tmp`) and rename.
  - Refuses to overwrite source ROMs in-place unless `--in-place` is explicitly passed.

---

## Supported Patch Formats

rompatch auto-detects the patch format from the file signature, falling back to the file extension. Every listed format can be both **applied** and **created**; use `--format <name>` to force a specific format.

| Format | Extensions | Apply | Create | Notes |
|---|:---:|:---:|:---:|---|
| **IPS** | `.ips` | Yes | Yes | Standard + RLE records, 16 MB limit, truncation |
| **BPS** | `.bps` | Yes | Yes | All 4 actions, source/target/patch CRC32 |
| **UPS** | `.ups` | Yes | Yes | XOR byte-delta streaming, CRC32 trailer |
| **xdelta / VCDIFF** | `.xdelta`, `.vcdiff`, `.delta` | Yes | Yes | RFC 3284, pure Go |
| **PPF** | `.ppf` | Yes | Yes | v1/v2/v3/v4, LBA + CD EDC/ECC fixup |
| **NINJA / RUP** | `.rup`, `.nin` | Yes | Yes | v1/v2, MD5 checks, N64 endian conversion |
| **DPS** | `.dps` | Yes | Yes | Legacy translation patches |
| **XPS** | `.xps` | Yes | Yes | DeHackEd/SNES, copier header flags |
| **BSDIFF4** | `.bsdiff`, `.bdf` | Yes | Yes | bzip2 blocks, 64-bit offsets |
| **HDiff** | `.hdiff` | Yes | Yes | Sliding-window streaming |
| **GDIFF** | `.gdiff` | Yes | Yes | W3C generic byte-code diff |
| **IPS32** | `.ips32` | Yes | Yes | 32-bit offsets, >16 MB ROMs |
| **IPS64** | `.ips64` | Yes | Yes | 64-bit offsets, >16 MB ROMs |
| **IPS-C** | `.ipsc` | Yes | Yes | IPS with source/target CRC32 trailer |
| **xdelta 1.x** | `.xdelta1` | Yes | Yes | Legacy pre-RFC 3284 format |
| **ZDelta** | `.zdp`, `.zdelta` | Yes | Yes | zlib Huffman + sliding dictionaries |
| **SBI** | `.sbi` | Yes | Yes | LibCrypt Q-subchannel injection |
| **Amiga ADF** | `.adf`, `.adfd` | Yes | Yes | Track/sector diff, bootblock checksum |
| **C64 D64** | `.d64`, `.d64d` | Yes | Yes | 1541 T/S diff, BAM recalculation |
| **PC-98 / X68000** | `.fdi`, `.hdi`, `.fdid` | Yes | Yes | Geometry-aware disk diffs |
| **EBP** | `.ebp` | Yes | Yes | EarthBound PK Hack expanded SNES |
| **MAME CHD** | `.chd` | Yes | Yes | V3/V4/V5 parent-clone hunks |
| **Assembly-aware** | `.asmdiff`, `.disasm` | Yes | Yes | Relocation-aware M68k/MIPS diffs |

> `--format` accepts either the format name above or its extension (e.g. `--format bps` or `--format .bps`).

### How to Patch Each Format

All formats share the same CLI commands; the format is detected automatically (or forced with `--format`):

```bash
# Apply any patch to a source ROM
rompatch apply <patch> <source> [output]

# Create a patch from original + modified ROM (format from extension)
rompatch create <source> <target> <patch>

# Inspect a patch's format, checksums, and size requirements
rompatch info <patch>

# Verify compatibility in memory without writing output
rompatch verify <patch> <source>
```

Format-specific examples:

```bash
# IPS / IPS32 / IPS64 / IPS-C (ROM byte patches; use 32/64 for >16 MB)
rompatch apply translation.ips game.sfc
rompatch apply big.ips32 arcade.bin -o patched.bin
rompatch apply big.ips64 n64.z64    -o patched.z64
rompatch apply check.ipsc game.gba

# BPS / UPS / xdelta / ZDelta (general delta formats)
rompatch apply hack.bps game.sfc
rompatch apply delta.ups game.z64
rompatch apply update.xdelta disc.bin -o patched.bin
rompatch apply old.xdelta1 game.sfc
rompatch apply compressed.zdp game.sfc

# NINJA/RUP, DPS, XPS (N64/SNES translation formats)
rompatch apply update.rup game.z64
rompatch apply patch.nin game.z64
rompatch apply legacy.dps game.sfc
rompatch apply translated.xps game.sfc

# PPF, SBI, CHD (optical/disc formats; auto EDC/ECC + subchannel fixup)
rompatch apply translation.ppf game.bin -o patched.bin
rompatch apply protect.sbi game.bin -o patched.bin
rompatch apply parentclone.chd game.chd -o patched.chd

# BSDIFF / HDiff / GDIFF / Assembly-aware (modern binary diffs)
rompatch apply delta.bsdiff app.bin -o patched.bin
rompatch apply update.hdiff app.bin -o patched.bin
rompatch apply diff.gdiff app.bin -o patched.bin
rompatch apply reloc.asmdiff game.bin -o patched.bin

# ADF / D64 / FDI-HDI (vintage disk images)
rompatch apply disk.adf disk.adf    -o patched.adf
rompatch apply disk.d64 disk.d64    -o patched.d64
rompatch apply disk.hdi disk.hdi    -o patched.hdi

# EBP (expanded SNES ROM)
rompatch apply earthbound.ebp game.sfc

# Force a format when the extension is unknown or misleading
rompatch apply --format bps archive.zip#payload.bin game.sfc
```

Patches and ROMs may be read straight from archives using the `archive.zip` or `archive.zip#inner_file.ext` syntax for any of the commands above.

---

## Installation & Building

### Prerequisites
- Go 1.21 or higher

### Build Static Binary
```bash
# Using Make
make build

# Or using go directly (pure static binary, no CGo required)
CGO_ENABLED=0 go build -o rompatch ./cmd/rompatch
```

### Makefile Targets
```bash
make help          # List all available make targets
make build         # Build binary
make test          # Run tests
make fmt           # Format code
make vet           # Run go vet
make cross-compile # Build binaries for macOS, Linux, and Windows
make clean         # Remove built binaries
```

### Cross-Compilation Targets
```bash
# macOS Apple Silicon
GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -o rompatch-darwin-arm64 ./cmd/rompatch

# macOS Intel
GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go build -o rompatch-darwin-amd64 ./cmd/rompatch

# Linux AMD64
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o rompatch-linux-amd64 ./cmd/rompatch

# Linux ARM64
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o rompatch-linux-arm64 ./cmd/rompatch

# Windows AMD64
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o rompatch-windows-amd64.exe ./cmd/rompatch
```

---

## CLI Usage

```text
Usage:
  rompatch [flags]
  rompatch [command]

Available Commands:
  apply       Apply a patch to a source ROM
  create      Generate a patch from two ROMs
  info        Inspect metadata, format, target checksums, and size requirements
  verify      Validate compatibility without writing output
  hash        Compute CRC32, MD5, SHA-1, and SHA-256 hashes
  help        Help about any command

Flags:
  -o, --output string   explicit destination file path
  -f, --force           ignore source checksum mismatches and proceed anyway
      --format string   force specific patch format (ips, bps, ups, xdelta, ppf, rup, dps, xps, bsdiff, hdiff, gdiff, ips32, ips64, ipsc, xdelta1, zdelta, sbi, adf, d64, fdi, ebp, chd, disasm)
      --no-quirks       disable automatic console-specific header/endian normalization
      --dry-run         execute patching in-memory and report verification without disk writes
      --in-place        allow overwriting source file in-place
  -h, --help            help for rompatch
```

### Examples

#### 1. Apply a Patch
```bash
# Default output name: game.patched.sfc
rompatch apply patch.bps game.sfc

# Apply directly from a ZIP archive
rompatch apply archive.zip#translation.bps rom.zip#game.sfc -o out.sfc

# Explicit destination output
rompatch apply translation.ips game.ws -o english.ws

# Overwrite input in-place
rompatch apply --in-place patch.bps game.sfc

# Ignore source checksum mismatch
rompatch apply --force patch.bps game.sfc

# Apply modern binary diff or console-specific patches
rompatch apply delta.bsdiff original.bin -o patched.bin
rompatch apply update.rup game.z64
```

#### 2. Create a Patch
```bash
# Format inferred from extension (.bps, .ips, .ups, .xdelta, .ppf, .rup, .dps, .xps,
# .bsdiff, .hdiff, .gdiff, .ips32, .ips64, .ipsc, .xdelta1, .zdp, .sbi, .adf, .d64,
# .fdi, .hdi, .ebp, .chd, .asmdiff)
rompatch create clean.sfc hacked.sfc patch.bps

# Force format explicitly
rompatch create --format bsdiff base.bin modded.bin patch.bsdiff
```

#### 3. Inspect Patch Info
```bash
rompatch info patch.bps
rompatch info patch.rup
rompatch info update.bsdiff
```

#### 4. Verify Compatibility Without Writing
```bash
rompatch verify patch.bps game.sfc
rompatch verify archive.zip#patch.rup rom.zip#game.z64
```

#### 5. Hash a ROM or Patch
```bash
rompatch hash game.sfc
rompatch hash --sha256 game.sfc
rompatch hash archive.zip#game.sfc
```

---

## Exit Codes

| Code | Meaning |
|:---:|---|
| `0` | Success |
| `1` | General I/O or syntax error |
| `2` | Source checksum mismatch |
| `3` | Corrupt or invalid patch structure |

---

## Running Tests

```bash
# Run all unit and integration tests
go test -v ./...
```

---

## License

Released under the [GNU General Public License v3.0](LICENSE).
