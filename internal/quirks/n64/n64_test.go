package n64

import (
	"bytes"
	"testing"
)

func TestN64EndianRoundTrip(t *testing.T) {
	// Native .z64 ROM starting with 0x80 0x37 0x12 0x40
	z64Data := make([]byte, 1024)
	copy(z64Data[:4], MagicZ64)
	for i := 4; i < len(z64Data); i++ {
		z64Data[i] = byte(i % 256)
	}

	if DetectEndianFormat(z64Data) != FormatZ64 {
		t.Fatalf("expected FormatZ64")
	}

	// 1. Z64 -> V64 -> Z64
	v64Data := FromZ64(z64Data, FormatV64)
	if DetectEndianFormat(v64Data) != FormatV64 {
		t.Fatalf("expected FormatV64 after conversion")
	}
	if !bytes.Equal(v64Data[:4], MagicV64) {
		t.Errorf("expected MagicV64 header, got %X", v64Data[:4])
	}

	recoveredFromV64, modified := ToZ64(v64Data)
	if !modified {
		t.Errorf("expected modified to be true when converting V64 to Z64")
	}
	if !bytes.Equal(recoveredFromV64, z64Data) {
		t.Fatalf("V64 round trip failed: recovered != original Z64")
	}

	// 2. Z64 -> N64 -> Z64
	n64Data := FromZ64(z64Data, FormatN64)
	if DetectEndianFormat(n64Data) != FormatN64 {
		t.Fatalf("expected FormatN64 after conversion")
	}
	if !bytes.Equal(n64Data[:4], MagicN64) {
		t.Errorf("expected MagicN64 header, got %X", n64Data[:4])
	}

	recoveredFromN64, modified := ToZ64(n64Data)
	if !modified {
		t.Errorf("expected modified to be true when converting N64 to Z64")
	}
	if !bytes.Equal(recoveredFromN64, z64Data) {
		t.Fatalf("N64 round trip failed: recovered != original Z64")
	}

	// 3. V64 -> N64 and N64 -> V64 via Z64
	zFromV, _ := ToZ64(v64Data)
	nFromV := FromZ64(zFromV, FormatN64)
	if !bytes.Equal(nFromV, n64Data) {
		t.Fatalf("V64 -> Z64 -> N64 mismatch")
	}
}
