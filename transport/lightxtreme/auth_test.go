package lightxtreme

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestFallbackUsesSHA256(t *testing.T) {
	password := "short-password"
	got := Auth(password, 3)
	want := sha256.Sum256([]byte(password))
	if got != want {
		t.Fatalf("fallback auth mismatch: %x", got)
	}
}

func TestHexPasswordLayout(t *testing.T) {
	password := "00112233445566778899aabbccddeeff"
	decoded, err := hex.DecodeString(password)
	if err != nil {
		t.Fatal(err)
	}
	first := Auth(password, 3)
	if !bytes.Equal(first[:16], decoded) {
		t.Fatalf("first half must be the decoded password: %x", first)
	}
	if bytes.Equal(first[16:], decoded) {
		t.Fatalf("timestamp half must be masked")
	}
}
