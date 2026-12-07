package checksum

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"hash/crc32"
)

// Checksums holds the calculated hash values for a byte slice.
type Checksums struct {
	Size   int
	CRC32  uint32
	MD5    string
	SHA1   string
	SHA256 string
}

// CRC32IEEE calculates the IEEE 802.3 CRC32 checksum of data.
func CRC32IEEE(data []byte) uint32 {
	return crc32.ChecksumIEEE(data)
}

// MD5 calculates the MD5 hex string of data.
func MD5(data []byte) string {
	sum := md5.Sum(data)
	return hex.EncodeToString(sum[:])
}

// SHA1 calculates the SHA-1 hex string of data.
func SHA1(data []byte) string {
	sum := sha1.Sum(data)
	return hex.EncodeToString(sum[:])
}

// SHA256 calculates the SHA-256 hex string of data.
func SHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// CalculateAll computes CRC32, MD5, SHA-1, and SHA-256 in one pass.
func CalculateAll(data []byte) Checksums {
	return Checksums{
		Size:   len(data),
		CRC32:  CRC32IEEE(data),
		MD5:    MD5(data),
		SHA1:   SHA1(data),
		SHA256: SHA256(data),
	}
}
