package fsutil

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Known ROM and patch extensions to prioritize when extracting from archives.
var preferredExtensions = []string{
	".sfc", ".smc", ".nes", ".fds", ".md", ".bin", ".gen", ".smd",
	".z64", ".n64", ".v64", ".gb", ".gbc", ".gba", ".ws", ".wsc",
	".pce", ".iso", ".img",
	".ips", ".bps", ".ups", ".xdelta", ".vcdiff", ".ppf", ".rup", ".nin",
	".dps", ".xps", ".bsdiff", ".bdf", ".hdiff", ".gdiff",
}

// ReadFileOrArchive reads a file from disk, transparently extracting from .zip or .tar.gz archives in-memory.
// Syntax support:
// - "archive.zip" -> auto-detects primary candidate inside
// - "archive.zip#inner_file.nes" or "archive.zip::inner_file.nes" -> extracts specified member
func ReadFileOrArchive(path string) ([]byte, string, error) {
	subfile := ""
	actualPath := path

	if idx := strings.Index(path, "#"); idx != -1 {
		actualPath = path[:idx]
		subfile = path[idx+1:]
	} else if idx := strings.Index(path, "::"); idx != -1 {
		actualPath = path[:idx]
		subfile = path[idx+2:]
	}

	data, err := os.ReadFile(actualPath)
	if err != nil {
		return nil, "", err
	}

	// Check if this is an archive
	isZip := (len(data) >= 4 && data[0] == 'P' && data[1] == 'K' && data[2] == 0x03 && data[3] == 0x04) ||
		strings.EqualFold(filepath.Ext(actualPath), ".zip")

	isGzip := (len(data) >= 2 && data[0] == 0x1F && data[1] == 0x8B) ||
		strings.EqualFold(filepath.Ext(actualPath), ".tar.gz") ||
		strings.EqualFold(filepath.Ext(actualPath), ".tgz")

	isTar := strings.EqualFold(filepath.Ext(actualPath), ".tar")

	if isZip {
		return extractFromZip(data, subfile, filepath.Base(actualPath))
	} else if isGzip || isTar {
		return extractFromTar(data, isGzip, subfile, filepath.Base(actualPath))
	}

	return data, filepath.Base(actualPath), nil
}

func extractFromZip(zipData []byte, requestedFile string, archiveName string) ([]byte, string, error) {
	r, err := zip.NewReader(bytes.NewReader(zipData), int64(len(zipData)))
	if err != nil {
		return nil, "", fmt.Errorf("failed to open zip archive %s: %w", archiveName, err)
	}

	var bestFile *zip.File
	var fallbackFile *zip.File

	for _, f := range r.File {
		if f.FileInfo().IsDir() {
			continue
		}
		name := f.Name
		if strings.HasPrefix(name, "__MACOSX/") || strings.HasSuffix(name, ".DS_Store") {
			continue
		}

		if requestedFile != "" {
			if strings.EqualFold(name, requestedFile) || strings.EqualFold(filepath.Base(name), requestedFile) {
				return readZipFile(f)
			}
		}

		if fallbackFile == nil {
			fallbackFile = f
		}

		ext := strings.ToLower(filepath.Ext(name))
		for _, pref := range preferredExtensions {
			if ext == pref {
				bestFile = f
				break
			}
		}
		if bestFile != nil {
			break
		}
	}

	if requestedFile != "" {
		return nil, "", fmt.Errorf("file %q not found in archive %s", requestedFile, archiveName)
	}

	target := bestFile
	if target == nil {
		target = fallbackFile
	}
	if target == nil {
		return nil, "", fmt.Errorf("no usable files found in zip archive %s", archiveName)
	}

	return readZipFile(target)
}

func readZipFile(f *zip.File) ([]byte, string, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, "", err
	}
	defer rc.Close()

	data, err := io.ReadAll(rc)
	if err != nil {
		return nil, "", err
	}
	return data, filepath.Base(f.Name), nil
}

func extractFromTar(data []byte, isGzip bool, requestedFile string, archiveName string) ([]byte, string, error) {
	var r io.Reader = bytes.NewReader(data)
	if isGzip {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return nil, "", fmt.Errorf("failed to decompress gzip archive %s: %w", archiveName, err)
		}
		defer gz.Close()
		r = gz
	}

	tr := tar.NewReader(r)
	type fileEntry struct {
		name string
		data []byte
	}
	var entries []fileEntry

	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, "", fmt.Errorf("error reading tar archive %s: %w", archiveName, err)
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA {
			continue
		}

		name := header.Name
		if strings.HasPrefix(name, "__MACOSX/") || strings.HasSuffix(name, ".DS_Store") {
			continue
		}

		content, err := io.ReadAll(tr)
		if err != nil {
			return nil, "", err
		}

		if requestedFile != "" {
			if strings.EqualFold(name, requestedFile) || strings.EqualFold(filepath.Base(name), requestedFile) {
				return content, filepath.Base(name), nil
			}
		}

		entries = append(entries, fileEntry{name: name, data: content})
	}

	if requestedFile != "" {
		return nil, "", fmt.Errorf("file %q not found in tar archive %s", requestedFile, archiveName)
	}

	var bestEntry *fileEntry
	for i := range entries {
		ext := strings.ToLower(filepath.Ext(entries[i].name))
		for _, pref := range preferredExtensions {
			if ext == pref {
				bestEntry = &entries[i]
				break
			}
		}
		if bestEntry != nil {
			break
		}
	}

	if bestEntry == nil && len(entries) > 0 {
		bestEntry = &entries[0]
	}

	if bestEntry == nil {
		return nil, "", fmt.Errorf("no usable files found in tar archive %s", archiveName)
	}

	return bestEntry.data, filepath.Base(bestEntry.name), nil
}
