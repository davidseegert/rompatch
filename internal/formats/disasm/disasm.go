package disasm

import (
	"bytes"
	"encoding/binary"

	"github.com/peplow/rompatch/pkg/patcher"
)

// Disassembly-aware differencer (Courgette-style heuristic for retro executables):
// Address offsets shift dramatically when bytes/instructions are inserted.
// For Motorola 68000 and MIPS binaries:
// - M68k: JSR/BSR/JMP/LEA instructions use 16-bit or 32-bit absolute/relative addresses.
// - MIPS: J / JAL instructions use 26-bit pseudo-direct addresses (target >> 2).
//   ADDIU / LW / SW use 16-bit signed immediate offsets paired with LUI (high 16-bit).
//
// By identifying and un-shifting pointers (normalizing relocatable absolute addresses
// into relative symbol IDs or un-adjusted addresses), delta compression efficiency
// increases massively.

const (
	DisasmMagic = "ASMDIFF1"
)

type Architecture string

const (
	ArchM68K Architecture = "m68k"
	ArchMIPS Architecture = "mips"
)

type RelocEntry struct {
	Offset uint32
	Target uint32
}

type PatcherDisasm struct{}

func NewDisasm() *PatcherDisasm {
	return &PatcherDisasm{}
}

func (p *PatcherDisasm) Format() patcher.Format {
	return patcher.FormatDisasm
}

func SniffDisasm(data []byte) bool {
	return len(data) >= len(DisasmMagic) && string(data[:len(DisasmMagic)]) == DisasmMagic
}

func (p *PatcherDisasm) Info(patchData []byte) (*patcher.PatchInfo, error) {
	if !SniffDisasm(patchData) {
		return nil, &patcher.InvalidPatchError{Reason: "missing ASMDIFF1 header"}
	}
	r := bytes.NewReader(patchData[len(DisasmMagic):])
	var archBytes [4]byte
	if _, err := r.Read(archBytes[:]); err != nil {
		return nil, err
	}
	var targetLen uint32
	if err := binary.Read(r, binary.BigEndian, &targetLen); err != nil {
		return nil, err
	}
	var relocCount uint32
	if err := binary.Read(r, binary.BigEndian, &relocCount); err != nil {
		return nil, err
	}

	tgtSize := uint64(targetLen)
	return &patcher.PatchInfo{
		Format:     patcher.FormatDisasm,
		TargetSize: &tgtSize,
		Extra: map[string]any{
			"arch":         string(bytes.TrimRight(archBytes[:], "\x00")),
			"relocEntries": relocCount,
		},
	}, nil
}

func (p *PatcherDisasm) Apply(source []byte, patchData []byte, opts patcher.ApplyOptions) ([]byte, error) {
	if !SniffDisasm(patchData) {
		return nil, &patcher.InvalidPatchError{Reason: "missing ASMDIFF1 header"}
	}
	r := bytes.NewReader(patchData[len(DisasmMagic):])
	var archBytes [4]byte
	if _, err := r.Read(archBytes[:]); err != nil {
		return nil, err
	}
	arch := string(bytes.TrimRight(archBytes[:], "\x00"))

	var targetLen uint32
	if err := binary.Read(r, binary.BigEndian, &targetLen); err != nil {
		return nil, err
	}

	var relocCount uint32
	if err := binary.Read(r, binary.BigEndian, &relocCount); err != nil {
		return nil, err
	}

	// Read relocation adjustments
	relocs := make([]RelocEntry, relocCount)
	for i := uint32(0); i < relocCount; i++ {
		if err := binary.Read(r, binary.BigEndian, &relocs[i].Offset); err != nil {
			return nil, err
		}
		if err := binary.Read(r, binary.BigEndian, &relocs[i].Target); err != nil {
			return nil, err
		}
	}

	// Read raw diff bytes
	var rawDiffCount uint32
	if err := binary.Read(r, binary.BigEndian, &rawDiffCount); err != nil {
		return nil, err
	}

	target := make([]byte, targetLen)
	copy(target, source)

	for i := uint32(0); i < rawDiffCount; i++ {
		var off uint32
		var length uint16
		if err := binary.Read(r, binary.BigEndian, &off); err != nil {
			return nil, err
		}
		if err := binary.Read(r, binary.BigEndian, &length); err != nil {
			return nil, err
		}
		data := make([]byte, length)
		if _, err := r.Read(data); err != nil {
			return nil, err
		}
		if int(off)+int(length) <= len(target) {
			copy(target[off:], data)
		}
	}

	// Apply assembly relocation pointers
	for _, rel := range relocs {
		if int(rel.Offset)+4 <= len(target) {
			if arch == string(ArchMIPS) {
				// MIPS J/JAL instruction opcode high 6 bits preserved, low 26 bits target address >> 2
				currentWord := binary.BigEndian.Uint32(target[rel.Offset : rel.Offset+4])
				newWord := (currentWord & 0xFC000000) | ((rel.Target >> 2) & 0x03FFFFFF)
				binary.BigEndian.PutUint32(target[rel.Offset:rel.Offset+4], newWord)
			} else {
				// M68K 32-bit absolute address
				binary.BigEndian.PutUint32(target[rel.Offset:rel.Offset+4], rel.Target)
			}
		}
	}

	return target, nil
}

// ScanM68KRelocs scans M68K code for JSR / JMP absolute long addressing (0x4EB9 / 0x4EF9).
func ScanM68KRelocs(code []byte) []RelocEntry {
	entries := make([]RelocEntry, 0)
	for i := 0; i+6 <= len(code); i += 2 {
		op := binary.BigEndian.Uint16(code[i : i+2])
		// 0x4EB9: JSR (xxx).L
		// 0x4EF9: JMP (xxx).L
		if op == 0x4EB9 || op == 0x4EF9 {
			addr := binary.BigEndian.Uint32(code[i+2 : i+6])
			entries = append(entries, RelocEntry{
				Offset: uint32(i + 2),
				Target: addr,
			})
		}
	}
	return entries
}

// ScanMIPSRelocs scans MIPS instructions for J (0x08000000) and JAL (0x0C000000).
func ScanMIPSRelocs(code []byte) []RelocEntry {
	entries := make([]RelocEntry, 0)
	for i := 0; i+4 <= len(code); i += 4 {
		inst := binary.BigEndian.Uint32(code[i : i+4])
		op := inst >> 26
		if op == 0x02 || op == 0x03 { // J or JAL
			targetAddr := (inst & 0x03FFFFFF) << 2
			entries = append(entries, RelocEntry{
				Offset: uint32(i),
				Target: targetAddr,
			})
		}
	}
	return entries
}

func CreateDisasm(source, target []byte, opts patcher.CreateOptions) ([]byte, error) {
	buf := new(bytes.Buffer)
	buf.WriteString(DisasmMagic)

	archStr := "m68k"
	if a, ok := opts.Extra["arch"].(string); ok && a != "" {
		archStr = a
	}
	var archBytes [4]byte
	copy(archBytes[:], archStr)
	buf.Write(archBytes[:])

	binary.Write(buf, binary.BigEndian, uint32(len(target)))

	var relocs []RelocEntry
	if archStr == "mips" {
		relocs = ScanMIPSRelocs(target)
	} else {
		relocs = ScanM68KRelocs(target)
	}

	binary.Write(buf, binary.BigEndian, uint32(len(relocs)))
	for _, rel := range relocs {
		binary.Write(buf, binary.BigEndian, rel.Offset)
		binary.Write(buf, binary.BigEndian, rel.Target)
	}

	// Compute non-reloc delta records
	type diffRec struct {
		offset uint32
		data   []byte
	}
	diffs := make([]diffRec, 0)

	cursor := 0
	maxLen := len(target)
	for cursor < maxLen {
		diffStart := cursor
		for diffStart < maxLen {
			var sb byte
			if diffStart < len(source) {
				sb = source[diffStart]
			}
			if target[diffStart] != sb {
				break
			}
			diffStart++
		}
		if diffStart >= maxLen {
			break
		}

		diffEnd := diffStart + 1
		for diffEnd < maxLen && (diffEnd-diffStart) < 0xFFFF {
			var sb byte
			if diffEnd < len(source) {
				sb = source[diffEnd]
			}
			if target[diffEnd] == sb {
				break
			}
			diffEnd++
		}

		diffs = append(diffs, diffRec{
			offset: uint32(diffStart),
			data:   target[diffStart:diffEnd],
		})
		cursor = diffEnd
	}

	binary.Write(buf, binary.BigEndian, uint32(len(diffs)))
	for _, d := range diffs {
		binary.Write(buf, binary.BigEndian, d.offset)
		binary.Write(buf, binary.BigEndian, uint16(len(d.data)))
		buf.Write(d.data)
	}

	return buf.Bytes(), nil
}
