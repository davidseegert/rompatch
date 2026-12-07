package tests

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/peplow/rompatch/internal/engine"
	"github.com/peplow/rompatch/pkg/patcher"
)

func TestCLIOperationsEndToEnd(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "rompatch-cli-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	srcPath := filepath.Join(tempDir, "base.rom")
	tgtPath := filepath.Join(tempDir, "target.rom")
	patchPath := filepath.Join(tempDir, "patch.bps")
	outPath := filepath.Join(tempDir, "output.rom")

	srcData := []byte("Base ROM data for CLI testing 1234567890")
	tgtData := []byte("Target ROM data for CLI testing 1234567890 - PATCHED!")

	if err := os.WriteFile(srcPath, srcData, 0644); err != nil {
		t.Fatalf("failed to write src: %v", err)
	}
	if err := os.WriteFile(tgtPath, tgtData, 0644); err != nil {
		t.Fatalf("failed to write tgt: %v", err)
	}

	// 1. Create patch
	createdPatch, fmtType, err := engine.Create(srcData, tgtData, patchPath, "", patcher.CreateOptions{})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if fmtType != patcher.FormatBPS {
		t.Errorf("expected FormatBPS, got %s", fmtType)
	}
	if err := os.WriteFile(patchPath, createdPatch, 0644); err != nil {
		t.Fatalf("failed to write patch file: %v", err)
	}

	// 2. Info command via engine
	p, err := engine.GetPatcher(fmtType)
	if err != nil {
		t.Fatalf("GetPatcher failed: %v", err)
	}
	info, err := p.Info(createdPatch)
	if err != nil {
		t.Fatalf("Info failed: %v", err)
	}
	if *info.SourceSize != uint64(len(srcData)) || *info.TargetSize != uint64(len(tgtData)) {
		t.Errorf("info size mismatch: %v, %v", *info.SourceSize, *info.TargetSize)
	}

	// 3. Verify command (in-memory dry run)
	verifyRes, err := engine.Apply(srcData, createdPatch, patchPath, "", patcher.ApplyOptions{})
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if !bytes.Equal(verifyRes.Target, tgtData) {
		t.Fatalf("Verify target mismatch")
	}

	// 4. Apply command
	applyRes, err := engine.Apply(srcData, createdPatch, patchPath, "", patcher.ApplyOptions{})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if err := os.WriteFile(outPath, applyRes.Target, 0644); err != nil {
		t.Fatalf("failed to write output: %v", err)
	}
	savedOutput, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("failed to read saved output: %v", err)
	}
	if !bytes.Equal(savedOutput, tgtData) {
		t.Fatalf("saved output != expected target data")
	}

	// 5. Checksum mismatch detection (Exit code 2)
	badSrc := []byte("Completely wrong source data")
	_, err = engine.Apply(badSrc, createdPatch, patchPath, "", patcher.ApplyOptions{Force: false})
	if err == nil {
		t.Fatalf("expected error on mismatched source")
	}
	var mismatchErr *patcher.ChecksumMismatchError
	if !bytes.Contains([]byte(err.Error()), []byte("checksum mismatch")) {
		t.Errorf("expected checksum mismatch error, got: %v", err)
	}

	// 6. Force bypasses source mismatch
	_, err = engine.Apply(badSrc, createdPatch, patchPath, "", patcher.ApplyOptions{Force: true})
	// Should not fail with source mismatch
	if errors.As(err, &mismatchErr) && mismatchErr.Type == "source" {
		t.Errorf("force flag failed to bypass source mismatch")
	}

	// 7. Corrupt patch structure detection (Exit code 3)
	corruptPatch := []byte("BPS1InvalidCorruptPatchData")
	_, err = engine.Apply(srcData, corruptPatch, patchPath, "", patcher.ApplyOptions{})
	if err == nil {
		t.Fatalf("expected error on corrupt patch")
	}
	if !bytes.Contains([]byte(err.Error()), []byte("corrupt or invalid patch")) {
		t.Errorf("expected corrupt patch error, got: %v", err)
	}
}
