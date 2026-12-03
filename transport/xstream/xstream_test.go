package xstream

import (
	"bytes"
	"testing"

	M "github.com/metacubex/sing/common/metadata"
)

func TestFirstBlockCarriesSeedAndEncryptedAddress(t *testing.T) {
	config := Config{
		Seed:       "seed-value",
		ExtraHex:   "00112233",
		FakeTCPHex: "16" + "03" + "0101",
	}
	block, stream, _, offset, err := BuildFirstBlock(config, M.ParseSocksaddr("example.com:443"))
	if err != nil {
		t.Fatal(err)
	}
	if offset != FakeHeaderLength+16+4 {
		t.Fatalf("offset = %d", offset)
	}
	if !bytes.HasPrefix(block[FakeHeaderLength:], TokenHMAC(config.Seed)) {
		t.Fatal("token hmac missing")
	}
	if !bytes.Equal(block[FakeHeaderLength+16:offset], []byte{0x00, 0x11, 0x22, 0x33}) {
		t.Fatal("extra key mismatch")
	}
	if block[offset] != IVLength {
		t.Fatalf("marker = %d", block[offset])
	}
	if stream == nil {
		t.Fatal("missing stream")
	}
	if len(block) <= offset+1+IVLength {
		t.Fatal("encrypted address missing")
	}
}

func TestPasswordSplit(t *testing.T) {
	if _, _, err := ParsePassword("no-colon"); err == nil {
		t.Fatal("expected error")
	}
	seed, extra, err := ParsePassword("abc:0011")
	if err != nil || seed != "abc" || extra != "0011" {
		t.Fatalf("%q %q %v", seed, extra, err)
	}
}
