package tests

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/peplow/rompatch/internal/engine"
	"github.com/peplow/rompatch/internal/fsutil"
	"github.com/peplow/rompatch/pkg/patcher"
)

func TestTask2_FullRegistryPipeline(t *testing.T) {
	formats := []patcher.Format{
		patcher.FormatIPS,
		patcher.FormatBPS,
		patcher.FormatUPS,
		patcher.FormatXDelta,
		patcher.FormatPPF,
		patcher.FormatRUP,
		patcher.FormatDPS,
		patcher.FormatXPS,
		patcher.FormatBSDiff,
		patcher.FormatHDiff,
		patcher.FormatGDiff,
	}

	source := make([]byte, 2048)
	for i := range source {
		source[i] = byte(i % 256)
	}

	target := make([]byte, 2048)
	copy(target, source)
	for i := 500; i < 700; i++ {
		target[i] = byte((i * 3) % 256)
	}

	for _, fmtType := range formats {
		t.Run(string(fmtType), func(t *testing.T) {
			pData, detectedFmt, err := engine.Create(source, target, "", string(fmtType), patcher.CreateOptions{
				Description: "Registry Pipeline Test",
			})
			if err != nil {
				t.Fatalf("Create %s failed: %v", fmtType, err)
			}
			if detectedFmt != fmtType {
				t.Errorf("expected format %s, got %s", fmtType, detectedFmt)
			}

			// Test Sniff / DetectFormat
			sniffed := patcher.DetectFormat(pData)
			if sniffed != fmtType {
				t.Errorf("DetectFormat mismatch for %s: got %s", fmtType, sniffed)
			}

			// Apply via Engine
			res, err := engine.Apply(source, pData, "", string(fmtType), patcher.ApplyOptions{})
			if err != nil {
				t.Fatalf("Apply %s failed: %v", fmtType, err)
			}

			if !bytes.Equal(res.Target, target) {
				t.Fatalf("Target content mismatch after applying %s", fmtType)
			}
		})
	}
}

func TestTask2_ArchiveDirectPatching(t *testing.T) {
	tmpDir := t.TempDir()

	source := []byte("Clean base ROM content inside archive.")
	target := []byte("Patched translation ROM content inside archive.")

	// Create BPS patch
	patchData, _, err := engine.Create(source, target, "", "bps", patcher.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}

	// Pack patch into patch.zip
	patchZipPath := filepath.Join(tmpDir, "patch.zip")
	bufP := new(bytes.Buffer)
	zwP := zip.NewWriter(bufP)
	wP, _ := zwP.Create("translation.bps")
	wP.Write(patchData)
	zwP.Close()
	if err := os.WriteFile(patchZipPath, bufP.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}

	// Pack source into rom.zip
	romZipPath := filepath.Join(tmpDir, "game.zip")
	bufR := new(bytes.Buffer)
	zwR := zip.NewWriter(bufR)
	wR, _ := zwR.Create("game.sfc")
	wR.Write(source)
	zwR.Close()
	if err := os.WriteFile(romZipPath, bufR.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}

	// Read directly through fsutil.ReadFileOrArchive
	pData, _, err := fsutil.ReadFileOrArchive(patchZipPath)
	if err != nil {
		t.Fatalf("failed reading patch from zip: %v", err)
	}
	sData, _, err := fsutil.ReadFileOrArchive(romZipPath)
	if err != nil {
		t.Fatalf("failed reading rom from zip: %v", err)
	}

	res, err := engine.Apply(sData, pData, "translation.bps", "", patcher.ApplyOptions{})
	if err != nil {
		t.Fatalf("Apply directly from archives failed: %v", err)
	}

	if !bytes.Equal(res.Target, target) {
		t.Fatalf("applied target mismatch")
	}
}
