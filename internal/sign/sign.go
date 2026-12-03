// Package sign signs and verifies job payloads with ed25519 over the exact bytes sent.
package sign

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
)

// KeyID is the first 8 bytes of SHA-256 of the public key, hex encoded.
func KeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:8])
}

func Sign(priv ed25519.PrivateKey, payload []byte) []byte { return ed25519.Sign(priv, payload) }

func Verify(pub ed25519.PublicKey, payload, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, payload, sig)
}

// CellSHA256 returns the lowercase hex SHA-256 of a cell source.
func CellSHA256(source string) string {
	h := sha256.Sum256([]byte(source))
	return hex.EncodeToString(h[:])
}
