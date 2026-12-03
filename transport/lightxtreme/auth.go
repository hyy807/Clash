package lightxtreme

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"sync"
	"time"
)

// DefaultPlatformMarker is the observed Android marker.
const DefaultPlatformMarker uint8 = 3

var (
	originOnce sync.Once
	originMS   int64
)

// Auth derives the 32-byte AnyTLS private authentication block.
// A 32-character lowercase or uppercase hex password is decoded to 16 bytes;
// anything else falls back to the plain SHA-256 of the UTF-8 password.
func Auth(password string, marker uint8) [32]byte {
	if len(password) == 32 {
		if p, err := hex.DecodeString(password); err == nil && len(p) == 16 {
			if marker == 0 {
				marker = DefaultPlatformMarker
			}
			originOnce.Do(func() { originMS = time.Now().UnixMilli() })
			var stamp [16]byte
			binary.BigEndian.PutUint64(stamp[:8], uint64(originMS)*10+uint64(marker))
			binary.BigEndian.PutUint64(stamp[8:], uint64(time.Now().UnixMilli()))
			var auth [32]byte
			copy(auth[:16], p)
			for i := range p {
				auth[16+i] = p[i] ^ stamp[i]
			}
			return auth
		}
	}
	return sha256.Sum256([]byte(password))
}
