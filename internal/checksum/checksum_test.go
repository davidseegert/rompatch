package checksum

import (
	"testing"
)

func TestCalculateAll(t *testing.T) {
	data := []byte("hello world")
	sums := CalculateAll(data)

	if sums.Size != len(data) {
		t.Errorf("expected size %d, got %d", len(data), sums.Size)
	}

	// Known hashes for "hello world"
	// CRC32 IEEE: 0x0D4A1185
	expectedCRC := uint32(0x0D4A1185)
	if sums.CRC32 != expectedCRC {
		t.Errorf("expected CRC32 0x%08X, got 0x%08X", expectedCRC, sums.CRC32)
	}

	expectedMD5 := "5eb63bbbe01eeed093cb22bb8f5acdc3"
	if sums.MD5 != expectedMD5 {
		t.Errorf("expected MD5 %s, got %s", expectedMD5, sums.MD5)
	}

	expectedSHA1 := "2aae6c35c94fcfb415dbe95f408b9ce91ee846ed"
	if sums.SHA1 != expectedSHA1 {
		t.Errorf("expected SHA1 %s, got %s", expectedSHA1, sums.SHA1)
	}

	expectedSHA256 := "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
	if sums.SHA256 != expectedSHA256 {
		t.Errorf("expected SHA256 %s, got %s", expectedSHA256, sums.SHA256)
	}
}
