package database

import (
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"

	"github.com/peplow/rompatch/internal/checksum"
)

// Logiqx XML DAT format definitions:
// Standard format used by No-Intro, Redump, and TOSEC.

type Datafile struct {
	XMLName xml.Name `xml:"datafile"`
	Header  Header   `xml:"header"`
	Games   []Game   `xml:"game"`
}

type Header struct {
	Name        string `xml:"name"`
	Description string `xml:"description"`
	Version     string `xml:"version"`
	Author      string `xml:"author"`
}

type Game struct {
	Name        string `xml:"name,attr"`
	Description string `xml:"description"`
	Roms        []Rom  `xml:"rom"`
}

type Rom struct {
	Name   string `xml:"name,attr"`
	Size   uint64 `xml:"size,attr"`
	CRC    string `xml:"crc,attr"`
	MD5    string `xml:"md5,attr"`
	SHA1   string `xml:"sha1,attr"`
	SHA256 string `xml:"sha256,attr"`
}

// Database holds in-memory indexed game records by CRC32, MD5, and SHA1.
type Database struct {
	ByCRC32 map[uint32]*GameRomInfo
	ByMD5   map[string]*GameRomInfo
	BySHA1  map[string]*GameRomInfo
}

type GameRomInfo struct {
	GameTitle string
	RomName   string
	Size      uint64
	CRC32     uint32
	MD5       string
	SHA1      string
}

// NewDatabase initializes empty DAT database.
func NewDatabase() *Database {
	return &Database{
		ByCRC32: make(map[uint32]*GameRomInfo),
		ByMD5:   make(map[string]*GameRomInfo),
		BySHA1:  make(map[string]*GameRomInfo),
	}
}

// LoadDAT parses a Logiqx XML DAT or simple CLRMamePro DAT string.
func (db *Database) LoadDAT(content []byte) error {
	var df Datafile
	if err := xml.Unmarshal(content, &df); err == nil && len(df.Games) > 0 {
		for _, g := range df.Games {
			for _, r := range g.Roms {
				crcVal, _ := strconv.ParseUint(r.CRC, 16, 32)
				info := &GameRomInfo{
					GameTitle: g.Name,
					RomName:   r.Name,
					Size:      r.Size,
					CRC32:     uint32(crcVal),
					MD5:       strings.ToLower(r.MD5),
					SHA1:      strings.ToLower(r.SHA1),
				}
				if info.CRC32 != 0 {
					db.ByCRC32[info.CRC32] = info
				}
				if info.MD5 != "" {
					db.ByMD5[info.MD5] = info
				}
				if info.SHA1 != "" {
					db.BySHA1[info.SHA1] = info
				}
			}
		}
		return nil
	}

	// Fallback: parse simple CLRMamePro or line-based format
	lines := strings.Split(string(content), "\n")
	var currentGame string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "game (") || strings.HasPrefix(line, "game {") {
			currentGame = ""
		}
		if strings.HasPrefix(line, "name ") {
			currentGame = strings.Trim(strings.TrimPrefix(line, "name "), "\" ")
		}
		if strings.HasPrefix(line, "rom (") {
			// rom ( name "game.bin" size 123 crc ABCD1234 )
			parts := strings.Fields(line)
			var crcStr, nameStr, md5Str, sha1Str string
			var sizeVal uint64
			for idx, p := range parts {
				switch strings.ToLower(p) {
				case "name":
					if idx+1 < len(parts) {
						nameStr = strings.Trim(parts[idx+1], "\"")
					}
				case "size":
					if idx+1 < len(parts) {
						sizeVal, _ = strconv.ParseUint(parts[idx+1], 10, 64)
					}
				case "crc":
					if idx+1 < len(parts) {
						crcStr = strings.Trim(parts[idx+1], "\"")
					}
				case "md5":
					if idx+1 < len(parts) {
						md5Str = strings.Trim(parts[idx+1], "\"")
					}
				case "sha1":
					if idx+1 < len(parts) {
						sha1Str = strings.Trim(parts[idx+1], "\"")
					}
				}
			}

			crcVal, _ := strconv.ParseUint(crcStr, 16, 32)
			info := &GameRomInfo{
				GameTitle: currentGame,
				RomName:   nameStr,
				Size:      sizeVal,
				CRC32:     uint32(crcVal),
				MD5:       strings.ToLower(md5Str),
				SHA1:      strings.ToLower(sha1Str),
			}
			if info.CRC32 != 0 {
				db.ByCRC32[info.CRC32] = info
			}
			if info.MD5 != "" {
				db.ByMD5[info.MD5] = info
			}
			if info.SHA1 != "" {
				db.BySHA1[info.SHA1] = info
			}
		}
	}

	return nil
}

// IdentifyROM looks up a ROM byte slice in the database.
func (db *Database) IdentifyROM(data []byte) *GameRomInfo {
	chk := checksum.CalculateAll(data)
	if match, ok := db.ByCRC32[chk.CRC32]; ok {
		return match
	}
	if match, ok := db.ByMD5[strings.ToLower(chk.MD5)]; ok {
		return match
	}
	if match, ok := db.BySHA1[strings.ToLower(chk.SHA1)]; ok {
		return match
	}
	return nil
}

// DiagnoseMismatch provides friendly human-readable advice when patch source checksum does not match.
func (db *Database) DiagnoseMismatch(actualData []byte, expectedCRC uint32) string {
	actualChk := checksum.CalculateAll(actualData)
	actualGame := db.IdentifyROM(actualData)
	expectedGame := db.ByCRC32[expectedCRC]

	actualTitle := fmt.Sprintf("Unknown ROM [CRC32: 0x%08X]", actualChk.CRC32)
	if actualGame != nil {
		actualTitle = fmt.Sprintf("'%s' [CRC: 0x%08X]", actualGame.GameTitle, actualGame.CRC32)
	}

	expectedTitle := fmt.Sprintf("target CRC: 0x%08X", expectedCRC)
	if expectedGame != nil {
		expectedTitle = fmt.Sprintf("'%s' [CRC: 0x%08X]", expectedGame.GameTitle, expectedGame.CRC32)
	}

	return fmt.Sprintf("Input file matches %s; patch requires %s.", actualTitle, expectedTitle)
}
