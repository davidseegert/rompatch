package patcher

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"
)

// FormatHandler defines registration information and capabilities for a patch format.
type FormatHandler struct {
	Format     Format
	Name       string
	Extensions []string
	MIMETypes  []string
	Sniff      func(data []byte) bool
	Patcher    Patcher
	Creator    Creator
}

var (
	registryMu sync.RWMutex
	handlers   = make(map[Format]FormatHandler)
)

// RegisterFormat registers a format handler in the global registry.
func RegisterFormat(h FormatHandler) {
	registryMu.Lock()
	defer registryMu.Unlock()
	handlers[h.Format] = h
}

// GetHandler retrieves the format handler for a given format.
func GetHandler(f Format) (FormatHandler, bool) {
	registryMu.RLock()
	defer registryMu.RUnlock()
	h, ok := handlers[f]
	return h, ok
}

// GetPatcher returns the Patcher implementation for the format.
func GetPatcher(f Format) (Patcher, error) {
	registryMu.RLock()
	defer registryMu.RUnlock()
	h, ok := handlers[f]
	if !ok || h.Patcher == nil {
		return nil, fmt.Errorf("%w: %s", ErrUnsupported, f)
	}
	return h.Patcher, nil
}

// GetCreator returns the Creator implementation for the format.
func GetCreator(f Format) (Creator, error) {
	registryMu.RLock()
	defer registryMu.RUnlock()
	h, ok := handlers[f]
	if !ok || h.Creator == nil {
		return nil, fmt.Errorf("%w: format %s does not support creation", ErrUnsupported, f)
	}
	return h.Creator, nil
}

// SupportedFormats returns a list of all registered formats.
func SupportedFormats() []Format {
	registryMu.RLock()
	defer registryMu.RUnlock()
	list := make([]Format, 0, len(handlers))
	for f := range handlers {
		list = append(list, f)
	}
	return list
}

// SniffFormat inspects data headers/signatures to detect the format.
func SniffFormat(data []byte) Format {
	registryMu.RLock()
	defer registryMu.RUnlock()

	for _, h := range handlers {
		if h.Sniff != nil && h.Sniff(data) {
			return h.Format
		}
	}
	return FormatUnknown
}

// SniffMIME returns the detected MIME-type or "application/octet-stream".
func SniffMIME(data []byte) string {
	registryMu.RLock()
	defer registryMu.RUnlock()

	for _, h := range handlers {
		if h.Sniff != nil && h.Sniff(data) && len(h.MIMETypes) > 0 {
			return h.MIMETypes[0]
		}
	}
	return "application/octet-stream"
}

// ResolveFormat determines the format given an optional forced format name, patch byte content, and file path.
func ResolveFormat(forceFormat string, patchData []byte, patchPath string) (Format, error) {
	registryMu.RLock()
	defer registryMu.RUnlock()

	if forceFormat != "" {
		target := strings.ToLower(strings.TrimSpace(forceFormat))
		for f, h := range handlers {
			if strings.EqualFold(string(f), target) || strings.EqualFold(h.Name, target) {
				return f, nil
			}
			for _, ext := range h.Extensions {
				if strings.EqualFold(strings.TrimPrefix(ext, "."), target) {
					return f, nil
				}
			}
		}
		return FormatUnknown, fmt.Errorf("unknown forced format: %s", forceFormat)
	}

	// 1. Signature sniff
	if len(patchData) > 0 {
		for _, h := range handlers {
			if h.Sniff != nil && h.Sniff(patchData) {
				return h.Format, nil
			}
		}
	}

	// 2. Extension fallback
	if patchPath != "" {
		ext := strings.ToLower(filepath.Ext(patchPath))
		if ext != "" {
			for f, h := range handlers {
				for _, registeredExt := range h.Extensions {
					if strings.EqualFold(registeredExt, ext) {
						return f, nil
					}
				}
			}
		}
	}

	return FormatUnknown, fmt.Errorf("%w: unable to detect patch format", ErrInvalidPatch)
}
