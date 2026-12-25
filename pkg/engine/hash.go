package engine

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync/atomic"
)

// MinHashKeyBytes is the shortest key SetHashKey accepts.
const MinHashKeyBytes = 16

// hashKey keys every PII hash. IPs and national IDs have so few possible values that an unkeyed hash can be
// reversed by trying them all, so the default is random per process rather than empty.
var hashKey atomic.Pointer[[]byte]

func init() {
	key := make([]byte, sha256.Size)
	_, _ = rand.Read(key) // never returns an error: crypto/rand aborts the program instead
	hashKey.Store(&key)
}

// SetHashKey sets the secret used by HashPII. Processes sharing a key produce matching hashes.
func SetHashKey(key []byte) error {
	if len(key) < MinHashKeyBytes {
		return fmt.Errorf("hash key must be at least %d bytes (got %d)", MinHashKeyBytes, len(key))
	}
	k := append([]byte(nil), key...)
	hashKey.Store(&k)
	return nil
}

// HashPII returns a short keyed hash (HMAC-SHA256) so logs can be correlated without exposing the value.
func HashPII(val string) string {
	mac := hmac.New(sha256.New, *hashKey.Load())
	mac.Write([]byte(val))
	var sum [sha256.Size]byte
	mac.Sum(sum[:0])
	var out [19]byte
	copy(out[:6], "[HASH:")
	hex.Encode(out[6:18], sum[:6])
	out[18] = ']'
	return string(out[:])
}
