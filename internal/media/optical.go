package media

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/peplow/rompatch/pkg/patcher"
)

// -------------------------------------------------------------
// Multi-Bin CUE Sheet Parser & Disc Image Reconstructor
// -------------------------------------------------------------

type CueTrack struct {
	Number   int
	DataType string // MODE1/2352, MODE2/2352, AUDIO, BINARY
	File     string
	Pregap   int // frames
	Postgap  int // frames
	Indices  map[int]int // index num -> frame
}

type CueSheet struct {
	Tracks []CueTrack
}

func ParseCue(cueContent string) (*CueSheet, error) {
	sheet := &CueSheet{Tracks: make([]CueTrack, 0)}
	scanner := bufio.NewScanner(strings.NewReader(cueContent))

	var currentFile string
	var currentTrack *CueTrack

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "REM") {
			continue
		}

		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}

		switch strings.ToUpper(parts[0]) {
		case "FILE":
			// FILE "track01.bin" BINARY
			firstQuote := strings.Index(line, "\"")
			lastQuote := strings.LastIndex(line, "\"")
			if firstQuote != -1 && lastQuote > firstQuote {
				currentFile = line[firstQuote+1 : lastQuote]
			} else if len(parts) >= 2 {
				currentFile = parts[1]
			}
		case "TRACK":
			// TRACK 01 MODE1/2352
			if currentTrack != nil {
				sheet.Tracks = append(sheet.Tracks, *currentTrack)
			}
			num, _ := strconv.Atoi(parts[1])
			mode := "MODE1/2352"
			if len(parts) >= 3 {
				mode = parts[2]
			}
			currentTrack = &CueTrack{
				Number:   num,
				DataType: mode,
				File:     currentFile,
				Indices:  make(map[int]int),
			}
		case "PREGAP":
			if currentTrack != nil && len(parts) >= 2 {
				currentTrack.Pregap = msfToFrames(parts[1])
			}
		case "POSTGAP":
			if currentTrack != nil && len(parts) >= 2 {
				currentTrack.Postgap = msfToFrames(parts[1])
			}
		case "INDEX":
			if currentTrack != nil && len(parts) >= 3 {
				idxNum, _ := strconv.Atoi(parts[1])
				currentTrack.Indices[idxNum] = msfToFrames(parts[2])
			}
		}
	}

	if currentTrack != nil {
		sheet.Tracks = append(sheet.Tracks, *currentTrack)
	}

	return sheet, nil
}

func msfToFrames(msf string) int {
	parts := strings.Split(msf, ":")
	if len(parts) != 3 {
		return 0
	}
	m, _ := strconv.Atoi(parts[0])
	s, _ := strconv.Atoi(parts[1])
	f, _ := strconv.Atoi(parts[2])
	return (m*60+s)*75 + f
}

// MergeMultiBin merges multiple track files according to CUE order into a single unified disc image.
func MergeMultiBin(sheet *CueSheet, files map[string][]byte) ([]byte, error) {
	out := new(bytes.Buffer)
	for _, track := range sheet.Tracks {
		data, ok := files[track.File]
		if !ok {
			return nil, fmt.Errorf("track file not provided: %s", track.File)
		}
		// Write pregap zero frames if specified
		if track.Pregap > 0 {
			out.Write(make([]byte, track.Pregap*2352))
		}
		out.Write(data)
		if track.Postgap > 0 {
			out.Write(make([]byte, track.Postgap*2352))
		}
	}
	return out.Bytes(), nil
}

// -------------------------------------------------------------
// Compressed Disc Containers: PSP CSO (Compressed ISO)
// -------------------------------------------------------------

const (
	CSOMagic = "CISO"
)

type CSOHeader struct {
	Magic      [4]byte
	HeaderSize uint32
	TotalBytes uint64
	BlockSize  uint32
	Version    byte
	Align      byte
	Reserved   [2]byte
}

func IsCSO(data []byte) bool {
	return len(data) >= 24 && string(data[:4]) == CSOMagic
}

// DecompressCSO uncompresses a PSP CSO image into a raw ISO byte slice.
func DecompressCSO(csoData []byte) ([]byte, error) {
	if !IsCSO(csoData) {
		return nil, &patcher.InvalidPatchError{Reason: "missing CISO magic"}
	}
	r := bytes.NewReader(csoData)
	var hdr CSOHeader
	if err := binary.Read(r, binary.LittleEndian, &hdr); err != nil {
		return nil, err
	}

	if hdr.BlockSize == 0 {
		hdr.BlockSize = 2048
	}
	totalBlocks := int((hdr.TotalBytes + uint64(hdr.BlockSize) - 1) / uint64(hdr.BlockSize))

	// Read block offset index (totalBlocks + 1 entries of 4 bytes)
	offsets := make([]uint32, totalBlocks+1)
	if err := binary.Read(r, binary.LittleEndian, &offsets); err != nil {
		return nil, &patcher.InvalidPatchError{Reason: "failed reading CSO block index"}
	}

	out := make([]byte, hdr.TotalBytes)
	alignShift := int(hdr.Align)

	for b := 0; b < totalBlocks; b++ {
		rawPos := offsets[b]
		isRaw := (rawPos & 0x80000000) != 0
		currOff := int(rawPos&0x7FFFFFFF) << alignShift
		nextOff := int(offsets[b+1]&0x7FFFFFFF) << alignShift

		outPos := b * int(hdr.BlockSize)
		endOut := outPos + int(hdr.BlockSize)
		if endOut > len(out) {
			endOut = len(out)
		}
		dest := out[outPos:endOut]

		if isRaw {
			// Uncompressed block
			copy(dest, csoData[currOff:currOff+len(dest)])
		} else {
			// Zlib compressed block
			compSize := nextOff - currOff
			if compSize <= 0 || currOff+compSize > len(csoData) {
				continue
			}
			zr, err := zlib.NewReader(bytes.NewReader(csoData[currOff : currOff+compSize]))
			if err != nil {
				continue
			}
			_, _ = io.ReadFull(zr, dest)
			zr.Close()
		}
	}

	return out, nil
}

// CompressCSO compresses raw ISO into a CSO container.
func CompressCSO(isoData []byte, blockSize int) ([]byte, error) {
	if blockSize <= 0 {
		blockSize = 2048
	}
	totalBlocks := (len(isoData) + blockSize - 1) / blockSize

	buf := new(bytes.Buffer)
	hdr := CSOHeader{
		HeaderSize: 24,
		TotalBytes: uint64(len(isoData)),
		BlockSize:  uint32(blockSize),
		Version:    1,
		Align:      0,
	}
	copy(hdr.Magic[:], CSOMagic)
	binary.Write(buf, binary.LittleEndian, &hdr)

	// Reserve space for index table
	indexPos := buf.Len()
	indexTableSize := (totalBlocks + 1) * 4
	buf.Write(make([]byte, indexTableSize))

	offsets := make([]uint32, totalBlocks+1)

	for b := 0; b < totalBlocks; b++ {
		offsets[b] = uint32(buf.Len())
		start := b * blockSize
		end := start + blockSize
		if end > len(isoData) {
			end = len(isoData)
		}
		chunk := isoData[start:end]

		// Try zlib compression
		compBuf := new(bytes.Buffer)
		zw := zlib.NewWriter(compBuf)
		zw.Write(chunk)
		zw.Close()

		if compBuf.Len() < len(chunk) {
			buf.Write(compBuf.Bytes())
		} else {
			// Store raw
			offsets[b] |= 0x80000000
			buf.Write(chunk)
		}
	}
	offsets[totalBlocks] = uint32(buf.Len())

	// Write back index table
	csoBytes := buf.Bytes()
	for i, off := range offsets {
		binary.LittleEndian.PutUint32(csoBytes[indexPos+i*4:indexPos+i*4+4], off)
	}

	return csoBytes, nil
}

// -------------------------------------------------------------
// PS1 on PSP (.PBP) Container Parsing & Patching
// -------------------------------------------------------------

const (
	PBPMagic = "\x00PBP"
)

type PBPHeader struct {
	Magic   [4]byte
	Version uint32
	Offsets [8]uint32
}

// Offsets in PBP:
// 0: PARAM.SFO
// 1: ICON0.PNG
// 2: ICON1.PMF
// 3: PIC0.PNG
// 4: PIC1.PNG
// 5: SND0.AT3
// 6: DATA.PSP
// 7: DATA.PSAR (Contains ISO or PS1 PSAR image)

func IsPBP(data []byte) bool {
	return len(data) >= 40 && string(data[:4]) == PBPMagic
}

func ExtractPSARFromPBP(pbpData []byte) ([]byte, error) {
	if !IsPBP(pbpData) {
		return nil, &patcher.InvalidPatchError{Reason: "missing \\0PBP magic"}
	}
	var hdr PBPHeader
	r := bytes.NewReader(pbpData[:40])
	if err := binary.Read(r, binary.LittleEndian, &hdr); err != nil {
		return nil, err
	}
	psarStart := int(hdr.Offsets[7])
	if psarStart >= len(pbpData) {
		return nil, &patcher.InvalidPatchError{Reason: "invalid DATA.PSAR offset in PBP"}
	}
	return pbpData[psarStart:], nil
}
