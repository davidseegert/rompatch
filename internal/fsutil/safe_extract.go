package fsutil

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ExtractZipSafe unpacks a zip archive into targetDir, protecting against Zip Slip directory traversal attacks.
func ExtractZipSafe(zipReader *zip.Reader, targetDir string) error {
	cleanTarget, err := filepath.Abs(targetDir)
	if err != nil {
		return err
	}

	for _, f := range zipReader.File {
		cleanName := filepath.Clean(f.Name)
		if strings.HasPrefix(cleanName, "..") || filepath.IsAbs(cleanName) {
			return fmt.Errorf("security violation: illegal path in archive: %s", f.Name)
		}

		destPath := filepath.Join(cleanTarget, cleanName)
		if !strings.HasPrefix(destPath, cleanTarget+string(filepath.Separator)) && destPath != cleanTarget {
			return fmt.Errorf("security violation: zip slip path traversal attempt: %s", f.Name)
		}

		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(destPath, 0755); err != nil {
				return err
			}
			continue
		}

		if err := os.MkdirAll(filepath.Dir(destPath), 0755); err != nil {
			return err
		}

		rc, err := f.Open()
		if err != nil {
			return err
		}

		outFile, err := os.OpenFile(destPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, f.Mode())
		if err != nil {
			rc.Close()
			return err
		}

		_, err = io.Copy(outFile, rc)
		outFile.Close()
		rc.Close()
		if err != nil {
			return err
		}
	}

	return nil
}
