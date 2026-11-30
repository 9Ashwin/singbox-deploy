package crypto_test

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"testing"

	"github.com/9Ashwin/singbox-deploy/internal/crypto"
)

func TestGenerateUUIDv4(t *testing.T) {
	u1, err := crypto.GenerateUUIDv4()
	if err != nil {
		t.Fatalf("GenerateUUIDv4 failed: %v", err)
	}
	u2, err := crypto.GenerateUUIDv4()
	if err != nil {
		t.Fatalf("GenerateUUIDv4 second call failed: %v", err)
	}

	re := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	if !re.MatchString(u1) {
		t.Fatalf("UUID %q does not match RFC 4122 v4 pattern", u1)
	}
	if u1 == u2 {
		t.Fatalf("expected unique UUIDs, got identical %q", u1)
	}
}

func TestGenerateRealityKeypair(t *testing.T) {
	kp, err := crypto.GenerateRealityKeypair()
	if err != nil {
		t.Fatalf("GenerateRealityKeypair failed: %v", err)
	}

	privBytes, err := base64.RawURLEncoding.DecodeString(kp.PrivateKey)
	if err != nil {
		t.Fatalf("private key is not valid RawURLEncoding: %v", err)
	}
	pubBytes, err := base64.RawURLEncoding.DecodeString(kp.PublicKey)
	if err != nil {
		t.Fatalf("public key is not valid RawURLEncoding: %v", err)
	}
	if len(privBytes) != 32 || len(pubBytes) != 32 {
		t.Fatalf("expected 32-byte X25519 keys, got priv=%d pub=%d", len(privBytes), len(pubBytes))
	}

	// Verify RFC 7748 clamping expected by sing-box/xray.
	if privBytes[0]&7 != 0 || privBytes[31]&128 != 0 || privBytes[31]&64 == 0 {
		t.Fatalf("private key is not RFC 7748 clamped")
	}

	// Verify mathematical correspondence between private and public keys.
	priv, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		t.Fatalf("invalid X25519 private key: %v", err)
	}
	derived := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	if derived != kp.PublicKey {
		t.Fatalf("public key mismatch: got %q, derived %q", kp.PublicKey, derived)
	}
}

func TestGenerateShortID(t *testing.T) {
	id, err := crypto.GenerateShortID()
	if err != nil {
		t.Fatalf("GenerateShortID failed: %v", err)
	}
	if len(id) != 16 {
		t.Fatalf("expected 16 hex chars, got len=%d (%q)", len(id), id)
	}
	if _, err := hex.DecodeString(id); err != nil {
		t.Fatalf("short ID %q is not valid hex: %v", id, err)
	}
}

func TestGeneratePassword(t *testing.T) {
	p1, err := crypto.GeneratePassword(24)
	if err != nil {
		t.Fatalf("GeneratePassword failed: %v", err)
	}
	p2, err := crypto.GeneratePassword(24)
	if err != nil {
		t.Fatalf("GeneratePassword second call failed: %v", err)
	}
	if len(p1) < 24 {
		t.Fatalf("expected password len >= 24, got %d", len(p1))
	}
	if p1 == p2 {
		t.Fatalf("expected unique passwords")
	}
	re := regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	if !re.MatchString(p1) {
		t.Fatalf("password %q contains unsafe characters", p1)
	}
}
