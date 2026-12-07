package fsutil

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func TestReadFileOrArchive_PlainFile(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "test.nes")
	content := []byte("NES-ROM-CONTENT")
	if err := os.WriteFile(filePath, content, 0644); err != nil {
		t.Fatal(err)
	}

	data, name, err := ReadFileOrArchive(filePath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if name != "test.nes" {
		t.Errorf("expected name test.nes, got %s", name)
	}
	if !bytes.Equal(data, content) {
		t.Errorf("content mismatch")
	}
}

func TestReadFileOrArchive_Zip(t *testing.T) {
	tmpDir := t.TempDir()
	zipPath := filepath.Join(tmpDir, "roms.zip")

	buf := new(bytes.Buffer)
	zw := zip.NewWriter(buf)

	// Add readme
	w1, _ := zw.Create("readme.txt")
	w1.Write([]byte("ignore this"))

	// Add rom
	w2, _ := zw.Create("game.sfc")
	romContent := []byte("SNES-ROM-DATA")
	w2.Write(romContent)

	zw.Close()

	if err := os.WriteFile(zipPath, buf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}

	// 1. Auto detect priority file (.sfc over .txt)
	data, name, err := ReadFileOrArchive(zipPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if name != "game.sfc" {
		t.Errorf("expected game.sfc, got %s", name)
	}
	if !bytes.Equal(data, romContent) {
		t.Errorf("content mismatch")
	}

	// 2. Explicit subfile selection
	data2, name2, err := ReadFileOrArchive(zipPath + "#readme.txt")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if name2 != "readme.txt" {
		t.Errorf("expected readme.txt, got %s", name2)
	}
	if string(data2) != "ignore this" {
		t.Errorf("content mismatch: %s", string(data2))
	}
}

func TestReadFileOrArchive_TarGz(t *testing.T) {
	tmpDir := t.TempDir()
	tarPath := filepath.Join(tmpDir, "bundle.tar.gz")

	buf := new(bytes.Buffer)
	gw := gzip.NewWriter(buf)
	tw := tar.NewWriter(gw)

	romContent := []byte("GENESIS-ROM-DATA")
	hdr := &tar.Header{
		Name: "game.md",
		Mode: 0600,
		Size: int64(len(romContent)),
	}
	tw.WriteHeader(hdr)
	tw.Write(romContent)

	tw.Close()
	gw.Close()

	if err := os.WriteFile(tarPath, buf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}

	data, name, err := ReadFileOrArchive(tarPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if name != "game.md" {
		t.Errorf("expected game.md, got %s", name)
	}
	if !bytes.Equal(data, romContent) {
		t.Errorf("content mismatch")
	}
}
