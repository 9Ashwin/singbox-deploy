package crypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

// RealityKeypair holds a Base64url-encoded (raw, unpadded) X25519 keypair
// compatible with sing-box and Xray REALITY configurations.
type RealityKeypair struct {
	PrivateKey string
	PublicKey  string
}

// GenerateUUIDv4 returns a cryptographically random RFC 4122 version 4 UUID.
func GenerateUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("read random bytes for uuid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// GenerateRealityKeypair generates an RFC 7748 clamped X25519 keypair encoded
// using unpadded URL-safe Base64, matching `sing-box generate reality-keypair`.
func GenerateRealityKeypair() (RealityKeypair, error) {
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return RealityKeypair{}, fmt.Errorf("read random bytes for reality keypair: %w", err)
	}
	// Clamp per RFC 7748 Section 5 so stored private key bytes match sing-box/xray.
	seed[0] &= 248
	seed[31] &= 127
	seed[31] |= 64

	priv, err := ecdh.X25519().NewPrivateKey(seed[:])
	if err != nil {
		return RealityKeypair{}, fmt.Errorf("derive x25519 private key: %w", err)
	}

	return RealityKeypair{
		PrivateKey: base64.RawURLEncoding.EncodeToString(seed[:]),
		PublicKey:  base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
	}, nil
}

// GenerateShortID generates an 8-byte (16 hex char) REALITY short_id.
func GenerateShortID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("read random bytes for short id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// GeneratePassword returns a URL-safe random secret of at least minLen characters.
func GeneratePassword(minLen int) (string, error) {
	byteLen := max((minLen*3+3)/4, 18)
	b := make([]byte, byteLen)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("read random bytes for password: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
