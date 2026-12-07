package tests

import (
	"archive/zip"
	"bytes"
	"testing"

	"github.com/peplow/rompatch/internal/engine"
	"github.com/peplow/rompatch/internal/fsutil"
	"github.com/peplow/rompatch/pkg/patcher"
)

// FuzzIPS tests the IPS decoder with arbitrary randomized bytes to ensure no panics or unbounded memory allocation.
func FuzzIPS(f *testing.F) {
	// Seed corpus with valid and edge-case IPS patches
	f.Add([]byte("PATCH\x00\x00\x00\x00\x01\xAAEOF"))
	f.Add([]byte("PATCH\x00\x00\x00\x00\x00\x00\x05\xFFEOF"))
	f.Add([]byte("PATCHEOF"))

	source := make([]byte, 1024)

	f.Fuzz(func(t *testing.T, patchData []byte) {
		// Decoder should cleanly return an error or succeed without panic/crash
		p, err := patcher.GetPatcher(patcher.FormatIPS)
		if err != nil {
			return
		}
		_, _ = p.Apply(source, patchData, patcher.ApplyOptions{})
	})
}

// FuzzBPS tests the BPS decoder with arbitrary randomized bytes.
func FuzzBPS(f *testing.F) {
	source := make([]byte, 2048)
	target := make([]byte, 2048)
	target[100] = 0x55

	seedPatch, _, err := engine.Create(source, target, "", "bps", patcher.CreateOptions{})
	if err == nil {
		f.Add(seedPatch)
	}
	f.Add([]byte("BPS1\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"))

	f.Fuzz(func(t *testing.T, patchData []byte) {
		p, err := patcher.GetPatcher(patcher.FormatBPS)
		if err != nil {
			return
		}
		_, _ = p.Apply(source, patchData, patcher.ApplyOptions{})
	})
}

// TestZipSlipPrevention ensures malicious archive paths with directory traversal are rejected.
func TestZipSlipPrevention(t *testing.T) {
	tmpDir := t.TempDir()

	buf := new(bytes.Buffer)
	zw := zip.NewWriter(buf)

	// Create malicious relative entry
	w, err := zw.Create("../../../etc/evil.txt")
	if err == nil {
		w.Write([]byte("malicious content"))
	}
	zw.Close()

	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}

	err = fsutil.ExtractZipSafe(zr, tmpDir)
	if err == nil {
		t.Fatalf("expected Zip Slip detection error, got nil")
	}
}
