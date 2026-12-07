package xdelta

import (
	"bytes"
	"testing"

	"github.com/peplow/rompatch/pkg/patcher"
)

func TestXDeltaPureGoRoundTrip(t *testing.T) {
	source := []byte("Hello World! This is a base test source buffer for testing xdelta patching in Go.")
	target := []byte("Hello World! This is a MODIFIED target buffer for testing xdelta patching in Go with new bytes appended.")

	patchBytes, err := createPureGo(source, target)
	if err != nil {
		t.Fatalf("createPureGo failed: %v", err)
	}

	p := New()
	info, err := p.Info(patchBytes)
	if err != nil {
		t.Fatalf("Info failed: %v", err)
	}

	if info.TargetSize == nil || *info.TargetSize != uint64(len(target)) {
		t.Fatalf("expected target size %d, got %v", len(target), info.TargetSize)
	}

	applied, err := p.Apply(source, patchBytes, patcher.ApplyOptions{})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	if !bytes.Equal(applied, target) {
		t.Fatalf("result mismatch:\ngot:  %s\nwant: %s", string(applied), string(target))
	}
}
