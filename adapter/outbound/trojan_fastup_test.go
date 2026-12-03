package outbound

import "testing"

func TestFastUPPasswordDerivation(t *testing.T) {
	if got := deriveFastUPPassword("password", ""); got != "password" {
		t.Fatalf("empty mpw changed password: %q", got)
	}
	if got := deriveFastUPPassword("password", "nonce"); got != "1fbeb37fc1aae52cd29b11a978362efa" {
		t.Fatalf("unexpected derived password: %q", got)
	}
}
