package fsutil

import (
	"fmt"
	"os"
	"path/filepath"
)

// CheckInPlaceOverwrite checks if the source and output paths point to the same file.
// If they do, it requires inPlaceAllowed == true.
func CheckInPlaceOverwrite(sourcePath, outputPath string, inPlaceAllowed bool) error {
	absSource, err1 := filepath.Abs(sourcePath)
	absOutput, err2 := filepath.Abs(outputPath)
	if err1 == nil && err2 == nil && absSource == absOutput {
		if !inPlaceAllowed {
			return fmt.Errorf("refusing to overwrite source file in-place (use --in-place to override)")
		}
		return nil
	}

	srcInfo, errSrc := os.Stat(sourcePath)
	outInfo, errOut := os.Stat(outputPath)
	if errSrc == nil && errOut == nil && os.SameFile(srcInfo, outInfo) {
		if !inPlaceAllowed {
			return fmt.Errorf("refusing to overwrite source file in-place (use --in-place to override)")
		}
	}
	return nil
}

// WriteFileAtomic writes data to a sibling temporary file and atomically renames it to destPath.
func WriteFileAtomic(destPath string, data []byte) error {
	dir := filepath.Dir(destPath)
	base := filepath.Base(destPath)

	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create directory: %w", err)
	}

	// Create sibling temp file
	tmpPattern := fmt.Sprintf(".%s.*.tmp", base)
	tmpFile, err := os.CreateTemp(dir, tmpPattern)
	if err != nil {
		return fmt.Errorf("failed to create temp file: %w", err)
	}
	tmpName := tmpFile.Name()

	// Ensure cleanup on failure
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmpFile.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmpFile.Write(data); err != nil {
		return fmt.Errorf("failed to write data to temp file: %w", err)
	}

	if err := tmpFile.Sync(); err != nil {
		return fmt.Errorf("failed to sync temp file: %w", err)
	}

	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("failed to close temp file: %w", err)
	}

	if err := os.Rename(tmpName, destPath); err != nil {
		return fmt.Errorf("failed to rename temp file to destination: %w", err)
	}

	cleanup = false
	return nil
}
