package onesocks

import (
	"bytes"
	"testing"

	M "github.com/metacubex/sing/common/metadata"
)

func TestKeyAndHeaderLayout(t *testing.T) {
	key := PasswordKey("secret", 16)
	hmac := PasswordHMAC("secret")
	if len(key) != 16 || len(hmac) != 16 {
		t.Fatal("bad key material")
	}
	iv := make([]byte, IVSize)
	header, err := BuildHeader(hmac, 4, iv)
	if err != nil {
		t.Fatal(err)
	}
	if header[0] != FrameMagic || header[1] != 4 {
		t.Fatalf("header prefix %x", header[:2])
	}
	if !bytes.Equal(header[2+4:2+4+16], hmac) {
		t.Fatal("hmac mismatch")
	}
	if header[2+4+16] != IVSize {
		t.Fatal("iv marker mismatch")
	}
}

func TestAddressRoundTrip(t *testing.T) {
	for _, address := range []M.Socksaddr{
		M.ParseSocksaddr("1.2.3.4:53"),
		M.ParseSocksaddr("[2001:db8::1]:443"),
		M.ParseSocksaddr("example.com:8080"),
	} {
		encoded, err := WriteAddress(nil, address)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := ReadAddress(bytes.NewReader(encoded))
		if err != nil {
			t.Fatal(err)
		}
		if decoded.String() != address.String() {
			t.Fatalf("%s != %s", decoded, address)
		}
	}
}

func TestCTRIsContinuous(t *testing.T) {
	key := PasswordKey("secret", 16)
	iv := bytes.Repeat([]byte{1}, IVSize)
	stream, err := NewCTR(key, iv)
	if err != nil {
		t.Fatal(err)
	}
	first := make([]byte, 4)
	second := make([]byte, 4)
	stream.XORKeyStream(first, []byte("abcd"))
	stream.XORKeyStream(second, []byte("efgh"))
	whole := make([]byte, 8)
	other, _ := NewCTR(key, iv)
	other.XORKeyStream(whole, []byte("abcdefgh"))
	if !bytes.Equal(append(first, second...), whole) {
		t.Fatal("CTR restarted")
	}
}
