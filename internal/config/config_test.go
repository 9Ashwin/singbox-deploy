package config_test

import (
	"strings"
	"testing"

	"github.com/9Ashwin/singbox-deploy/internal/config"
	"github.com/9Ashwin/singbox-deploy/internal/crypto"
)

func validSampleConfig(t *testing.T) config.Config {
	t.Helper()
	cfg, err := config.NewDefault("proxy.example.com")
	if err != nil {
		t.Fatalf("NewDefault failed: %v", err)
	}
	return cfg
}

func TestNewDefaultAndRoundTripEnv(t *testing.T) {
	cfg := validSampleConfig(t)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config should validate, got: %v", err)
	}

	envText := cfg.FormatEnv()
	parsed, err := config.ParseEnv(strings.NewReader(envText))
	if err != nil {
		t.Fatalf("ParseEnv failed: %v", err)
	}
	if err := parsed.Validate(); err != nil {
		t.Fatalf("parsed config failed validation: %v", err)
	}

	if parsed.Domain != "proxy.example.com" {
		t.Fatalf("Domain mismatch: got %q", parsed.Domain)
	}
	if parsed.Hy2Port != 443 || parsed.RealityPort != 8443 {
		t.Fatalf("unexpected default ports: hy2=%d reality=%d", parsed.Hy2Port, parsed.RealityPort)
	}
	if parsed.RealityPrivateKey != cfg.RealityPrivateKey || parsed.RealityPublicKey != cfg.RealityPublicKey {
		t.Fatalf("REALITY keypair did not round-trip")
	}
	if parsed.TLSCertPath != "/etc/letsencrypt/live/proxy.example.com/fullchain.pem" {
		t.Fatalf("unexpected default TLSCertPath: %q", parsed.TLSCertPath)
	}
}

func TestParseEnvHandlesCommentsQuotesAndDefaults(t *testing.T) {
	kp, err := crypto.GenerateRealityKeypair()
	if err != nil {
		t.Fatalf("GenerateRealityKeypair: %v", err)
	}
	uuid, err := crypto.GenerateUUIDv4()
	if err != nil {
		t.Fatalf("GenerateUUIDv4: %v", err)
	}

	raw := `
# Comment line
DOMAIN="edge.example.com"
HY2_PASSWORD='super-secret-password-123456'
REALITY_UUID=` + uuid + `
REALITY_PRIVATE_KEY=` + kp.PrivateKey + `
REALITY_PUBLIC_KEY=` + kp.PublicKey + `
REALITY_SHORT_ID=0123456789abcdef
`
	cfg, err := config.ParseEnv(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseEnv failed: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	if cfg.ServerAddr != "edge.example.com" {
		t.Fatalf("expected ServerAddr fallback to Domain, got %q", cfg.ServerAddr)
	}
	if cfg.RealityHandshakeServer != "www.microsoft.com" {
		t.Fatalf("expected default RealityHandshakeServer, got %q", cfg.RealityHandshakeServer)
	}
	if cfg.Hy2HopStart != 20000 || cfg.Hy2HopEnd != 40000 {
		t.Fatalf("expected default hop range 20000-40000, got %d-%d", cfg.Hy2HopStart, cfg.Hy2HopEnd)
	}
}

func TestValidateRejectsInvalidConfigs(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*config.Config)
		want   string
	}{
		{
			name:   "missing domain",
			mutate: func(c *config.Config) { c.Domain = "" },
			want:   "DOMAIN",
		},
		{
			name:   "placeholder domain rejected",
			mutate: func(c *config.Config) { c.Domain = "replace-me.example.com"; c.Hy2Password = "replace-me" },
			want:   "HY2_PASSWORD",
		},
		{
			name:   "invalid hop range",
			mutate: func(c *config.Config) { c.Hy2HopStart = 40000; c.Hy2HopEnd = 20000 },
			want:   "HY2_HOP",
		},
		{
			name:   "hop range overlapping hy2 port",
			mutate: func(c *config.Config) { c.Hy2Port = 25000; c.Hy2HopStart = 20000; c.Hy2HopEnd = 30000 },
			want:   "overlap",
		},
		{
			name:   "mismatched reality public key",
			mutate: func(c *config.Config) { c.RealityPublicKey = c.RealityPrivateKey },
			want:   "REALITY_PUBLIC_KEY",
		},
		{
			name:   "invalid short id",
			mutate: func(c *config.Config) { c.RealityShortID = "not-hex!" },
			want:   "REALITY_SHORT_ID",
		},
		{
			name:   "invalid interface name prevents shell injection",
			mutate: func(c *config.Config) { c.NetInterface = "eth0; rm -rf /" },
			want:   "NET_INTERFACE",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validSampleConfig(t)
			tc.mutate(&cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("expected validation error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}
