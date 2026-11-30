package config

import (
	"bufio"
	"cmp"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/9Ashwin/singbox-deploy/internal/crypto"
)

const (
	DefaultSingBoxImage   = "ghcr.io/sagernet/sing-box:v1.14.6"
	DefaultListenAddr     = "0.0.0.0"
	DefaultNodePrefix     = "SG"
	DefaultHy2Port        = 443
	DefaultHy2ClientUp    = 50
	DefaultHy2ClientDown  = 200
	DefaultHy2HopStart    = 20000
	DefaultHy2HopEnd      = 40000
	DefaultHy2HopInterval = 30
	DefaultHy2Masquerade  = "https://www.bing.com"
	DefaultTLSCertDir     = "/etc/letsencrypt"
	DefaultRealityPort    = 8443
	DefaultRealitySNI     = "www.microsoft.com"
	DefaultRealityHSPort  = 443
	DefaultNetInterface   = "eth0"
)

var (
	uuidPattern   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	ifacePattern  = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,32}$`)
	prefixPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,24}$`)
	hostPattern   = regexp.MustCompile(`^[a-zA-Z0-9._:-]+$`)
)

// Config holds all deployment and client rendering parameters loaded from .env.
type Config struct {
	Domain       string
	ServerAddr   string
	ListenAddr   string
	SingBoxImage string
	NodePrefix   string

	// Hysteria2 (UDP/QUIC)
	Hy2Port           int
	Hy2Password       string
	Hy2ObfsPassword   string
	Hy2ClientUpMbps   int
	Hy2ClientDownMbps int
	Hy2HopStart       int
	Hy2HopEnd         int
	Hy2HopInterval    int
	Hy2Masquerade     string
	TLSCertDir        string
	TLSCertPath       string
	TLSKeyPath        string

	// VLESS + REALITY (TCP)
	RealityPort            int
	RealityUUID            string
	RealityPrivateKey      string
	RealityPublicKey       string
	RealityShortID         string
	RealityServerName      string
	RealityHandshakeServer string
	RealityHandshakePort   int

	// Host networking
	NetInterface string
}

// NewDefault creates a Config pre-populated with fresh cryptographic secrets.
func NewDefault(domain string) (Config, error) {
	uuid, err := crypto.GenerateUUIDv4()
	if err != nil {
		return Config{}, err
	}
	hy2Pass, err := crypto.GeneratePassword(28)
	if err != nil {
		return Config{}, err
	}
	kp, err := crypto.GenerateRealityKeypair()
	if err != nil {
		return Config{}, err
	}
	shortID, err := crypto.GenerateShortID()
	if err != nil {
		return Config{}, err
	}

	cfg := Config{
		Domain:                 domain,
		ServerAddr:             domain,
		ListenAddr:             DefaultListenAddr,
		SingBoxImage:           DefaultSingBoxImage,
		NodePrefix:             DefaultNodePrefix,
		Hy2Port:                DefaultHy2Port,
		Hy2Password:            hy2Pass,
		Hy2ClientUpMbps:        DefaultHy2ClientUp,
		Hy2ClientDownMbps:      DefaultHy2ClientDown,
		Hy2HopStart:            DefaultHy2HopStart,
		Hy2HopEnd:              DefaultHy2HopEnd,
		Hy2HopInterval:         DefaultHy2HopInterval,
		Hy2Masquerade:          DefaultHy2Masquerade,
		TLSCertDir:             DefaultTLSCertDir,
		RealityPort:            DefaultRealityPort,
		RealityUUID:            uuid,
		RealityPrivateKey:      kp.PrivateKey,
		RealityPublicKey:       kp.PublicKey,
		RealityShortID:         shortID,
		RealityServerName:      DefaultRealitySNI,
		RealityHandshakeServer: DefaultRealitySNI,
		RealityHandshakePort:   DefaultRealityHSPort,
		NetInterface:           DefaultNetInterface,
	}
	cfg.applyDefaults()
	return cfg, nil
}

// HopEnabled reports whether UDP port hopping is configured.
func (c Config) HopEnabled() bool {
	return c.Hy2HopStart > 0 && c.Hy2HopEnd > 0
}

func (c *Config) applyDefaults() {
	c.ServerAddr = cmp.Or(c.ServerAddr, c.Domain)
	c.ListenAddr = cmp.Or(c.ListenAddr, DefaultListenAddr)
	c.SingBoxImage = cmp.Or(c.SingBoxImage, DefaultSingBoxImage)
	c.NodePrefix = cmp.Or(c.NodePrefix, DefaultNodePrefix)
	c.TLSCertDir = cmp.Or(c.TLSCertDir, DefaultTLSCertDir)
	if c.TLSCertPath == "" && c.Domain != "" {
		c.TLSCertPath = fmt.Sprintf("%s/live/%s/fullchain.pem", strings.TrimRight(c.TLSCertDir, "/"), c.Domain)
	}
	if c.TLSKeyPath == "" && c.Domain != "" {
		c.TLSKeyPath = fmt.Sprintf("%s/live/%s/privkey.pem", strings.TrimRight(c.TLSCertDir, "/"), c.Domain)
	}
	c.RealityServerName = cmp.Or(c.RealityServerName, DefaultRealitySNI)
	c.RealityHandshakeServer = cmp.Or(c.RealityHandshakeServer, c.RealityServerName)
	c.NetInterface = cmp.Or(c.NetInterface, DefaultNetInterface)
}

// ParseEnv parses a KEY=VALUE .env stream into a Config with defaults applied.
func ParseEnv(r io.Reader) (Config, error) {
	cfg := Config{
		Hy2Port:              DefaultHy2Port,
		Hy2ClientUpMbps:      DefaultHy2ClientUp,
		Hy2ClientDownMbps:    DefaultHy2ClientDown,
		Hy2HopStart:          DefaultHy2HopStart,
		Hy2HopEnd:            DefaultHy2HopEnd,
		Hy2HopInterval:       DefaultHy2HopInterval,
		Hy2Masquerade:        DefaultHy2Masquerade,
		RealityPort:          DefaultRealityPort,
		RealityHandshakePort: DefaultRealityHSPort,
	}

	scanner := bufio.NewScanner(r)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return Config{}, fmt.Errorf("line %d: expected KEY=VALUE", lineNo)
		}
		key = strings.TrimSpace(key)
		val = unquoteEnvValue(strings.TrimSpace(val))

		if err := cfg.setField(key, val); err != nil {
			return Config{}, fmt.Errorf("line %d (%s): %w", lineNo, key, err)
		}
	}
	if err := scanner.Err(); err != nil {
		return Config{}, fmt.Errorf("read env: %w", err)
	}

	cfg.applyDefaults()
	return cfg, nil
}

func unquoteEnvValue(v string) string {
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			return v[1 : len(v)-1]
		}
	}
	return v
}

func (c *Config) setField(key, val string) error {
	parseInt := func(s string) (int, error) {
		n, err := strconv.Atoi(s)
		if err != nil {
			return 0, fmt.Errorf("invalid integer %q", s)
		}
		return n, nil
	}

	switch key {
	case "DOMAIN":
		c.Domain = val
	case "SERVER_ADDR":
		c.ServerAddr = val
	case "LISTEN_ADDR":
		c.ListenAddr = val
	case "SINGBOX_IMAGE":
		c.SingBoxImage = val
	case "NODE_PREFIX":
		c.NodePrefix = val
	case "HY2_PORT":
		n, err := parseInt(val)
		if err != nil {
			return err
		}
		c.Hy2Port = n
	case "HY2_PASSWORD":
		c.Hy2Password = val
	case "HY2_OBFS_PASSWORD":
		c.Hy2ObfsPassword = val
	case "HY2_CLIENT_UP_MBPS":
		n, err := parseInt(val)
		if err != nil {
			return err
		}
		c.Hy2ClientUpMbps = n
	case "HY2_CLIENT_DOWN_MBPS":
		n, err := parseInt(val)
		if err != nil {
			return err
		}
		c.Hy2ClientDownMbps = n
	case "HY2_HOP_START":
		n, err := parseInt(val)
		if err != nil {
			return err
		}
		c.Hy2HopStart = n
	case "HY2_HOP_END":
		n, err := parseInt(val)
		if err != nil {
			return err
		}
		c.Hy2HopEnd = n
	case "HY2_HOP_INTERVAL":
		n, err := parseInt(val)
		if err != nil {
			return err
		}
		c.Hy2HopInterval = n
	case "HY2_MASQUERADE":
		c.Hy2Masquerade = val
	case "TLS_CERT_DIR":
		c.TLSCertDir = val
	case "TLS_CERT_PATH":
		c.TLSCertPath = val
	case "TLS_KEY_PATH":
		c.TLSKeyPath = val
	case "REALITY_PORT":
		n, err := parseInt(val)
		if err != nil {
			return err
		}
		c.RealityPort = n
	case "REALITY_UUID":
		c.RealityUUID = val
	case "REALITY_PRIVATE_KEY":
		c.RealityPrivateKey = val
	case "REALITY_PUBLIC_KEY":
		c.RealityPublicKey = val
	case "REALITY_SHORT_ID":
		c.RealityShortID = val
	case "REALITY_SERVER_NAME":
		c.RealityServerName = val
	case "REALITY_HANDSHAKE_SERVER":
		c.RealityHandshakeServer = val
	case "REALITY_HANDSHAKE_PORT":
		n, err := parseInt(val)
		if err != nil {
			return err
		}
		c.RealityHandshakePort = n
	case "NET_INTERFACE":
		c.NetInterface = val
	}
	return nil
}

// Validate checks all configuration fields for structural, cryptographic, and safety constraints.
func (c Config) Validate() error {
	var errs []error
	add := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf(format, args...))
	}

	if c.Domain == "" || !hostPattern.MatchString(c.Domain) {
		add("DOMAIN is required and must be a valid hostname")
	}
	if c.ServerAddr == "" || !hostPattern.MatchString(c.ServerAddr) {
		add("SERVER_ADDR must be a valid hostname or IP")
	}
	if !prefixPattern.MatchString(c.NodePrefix) {
		add("NODE_PREFIX must match [a-zA-Z0-9_-]{1,24}")
	}
	if c.Hy2Port < 1 || c.Hy2Port > 65535 {
		add("HY2_PORT must be in 1..65535")
	}
	if len(c.Hy2Password) < 16 || strings.ContainsAny(c.Hy2Password, "\r\n") {
		add("HY2_PASSWORD must be at least 16 characters with no line breaks")
	}
	if strings.ContainsAny(c.Hy2ObfsPassword, "\r\n") {
		add("HY2_OBFS_PASSWORD must not contain line breaks")
	}
	if c.Hy2ClientUpMbps < 1 || c.Hy2ClientDownMbps < 1 {
		add("HY2_CLIENT_UP_MBPS and HY2_CLIENT_DOWN_MBPS must be >= 1")
	}

	if c.Hy2HopStart != 0 || c.Hy2HopEnd != 0 {
		if c.Hy2HopStart < 1024 || c.Hy2HopEnd > 65535 || c.Hy2HopStart >= c.Hy2HopEnd {
			add("HY2_HOP_START and HY2_HOP_END must satisfy 1024 <= start < end <= 65535 (or both 0 to disable)")
		}
		if c.Hy2Port >= c.Hy2HopStart && c.Hy2Port <= c.Hy2HopEnd {
			add("HY2_PORT (%d) must not overlap HY2_HOP range (%d-%d)", c.Hy2Port, c.Hy2HopStart, c.Hy2HopEnd)
		}
		if c.Hy2HopInterval < 5 {
			add("HY2_HOP_INTERVAL must be >= 5 seconds")
		}
	}

	if c.TLSCertPath == "" || c.TLSKeyPath == "" {
		add("TLS_CERT_PATH and TLS_KEY_PATH are required")
	}

	if c.RealityPort < 1 || c.RealityPort > 65535 {
		add("REALITY_PORT must be in 1..65535")
	}
	if !uuidPattern.MatchString(c.RealityUUID) {
		add("REALITY_UUID must be a valid UUID")
	}
	if err := validateRealityKeypair(c.RealityPrivateKey, c.RealityPublicKey); err != nil {
		errs = append(errs, err)
	}
	if len(c.RealityShortID) < 2 || len(c.RealityShortID) > 16 || len(c.RealityShortID)%2 != 0 {
		add("REALITY_SHORT_ID must be 2..16 even-length hex characters")
	} else if _, err := hex.DecodeString(c.RealityShortID); err != nil {
		add("REALITY_SHORT_ID must be valid hex")
	}
	if c.RealityServerName == "" || !hostPattern.MatchString(c.RealityServerName) {
		add("REALITY_SERVER_NAME must be a valid hostname")
	}
	if c.RealityHandshakeServer == "" || !hostPattern.MatchString(c.RealityHandshakeServer) {
		add("REALITY_HANDSHAKE_SERVER must be a valid hostname or IP")
	}
	if c.RealityHandshakePort < 1 || c.RealityHandshakePort > 65535 {
		add("REALITY_HANDSHAKE_PORT must be in 1..65535")
	}
	if !ifacePattern.MatchString(c.NetInterface) {
		add("NET_INTERFACE must match [a-zA-Z0-9._-]{1,32}")
	}

	return errors.Join(errs...)
}

func validateRealityKeypair(privEncoded, pubEncoded string) error {
	privBytes, err := base64.RawURLEncoding.DecodeString(privEncoded)
	if err != nil || len(privBytes) != 32 {
		return errors.New("REALITY_PRIVATE_KEY must be a 32-byte raw-URL base64 X25519 key")
	}
	pubBytes, err := base64.RawURLEncoding.DecodeString(pubEncoded)
	if err != nil || len(pubBytes) != 32 {
		return errors.New("REALITY_PUBLIC_KEY must be a 32-byte raw-URL base64 X25519 key")
	}
	priv, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		return fmt.Errorf("REALITY_PRIVATE_KEY is invalid: %w", err)
	}
	derived := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	if derived != pubEncoded {
		return errors.New("REALITY_PUBLIC_KEY does not match REALITY_PRIVATE_KEY")
	}
	return nil
}

// FormatEnv serializes the Config into a documented .env file.
func (c Config) FormatEnv() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Core server identity\n")
	fmt.Fprintf(&b, "DOMAIN=%s\n", c.Domain)
	fmt.Fprintf(&b, "SERVER_ADDR=%s\n", c.ServerAddr)
	fmt.Fprintf(&b, "LISTEN_ADDR=%s\n", c.ListenAddr)
	fmt.Fprintf(&b, "SINGBOX_IMAGE=%s\n", c.SingBoxImage)
	fmt.Fprintf(&b, "NODE_PREFIX=%s\n", c.NodePrefix)
	fmt.Fprintf(&b, "NET_INTERFACE=%s\n\n", c.NetInterface)

	fmt.Fprintf(&b, "# Hysteria2 (UDP/QUIC primary — resists evening packet loss)\n")
	fmt.Fprintf(&b, "HY2_PORT=%d\n", c.Hy2Port)
	fmt.Fprintf(&b, "HY2_PASSWORD=%s\n", c.Hy2Password)
	fmt.Fprintf(&b, "HY2_OBFS_PASSWORD=%s\n", c.Hy2ObfsPassword)
	fmt.Fprintf(&b, "HY2_CLIENT_UP_MBPS=%d\n", c.Hy2ClientUpMbps)
	fmt.Fprintf(&b, "HY2_CLIENT_DOWN_MBPS=%d\n", c.Hy2ClientDownMbps)
	fmt.Fprintf(&b, "HY2_HOP_START=%d\n", c.Hy2HopStart)
	fmt.Fprintf(&b, "HY2_HOP_END=%d\n", c.Hy2HopEnd)
	fmt.Fprintf(&b, "HY2_HOP_INTERVAL=%d\n", c.Hy2HopInterval)
	fmt.Fprintf(&b, "HY2_MASQUERADE=%s\n", c.Hy2Masquerade)
	fmt.Fprintf(&b, "TLS_CERT_DIR=%s\n", c.TLSCertDir)
	fmt.Fprintf(&b, "TLS_CERT_PATH=%s\n", c.TLSCertPath)
	fmt.Fprintf(&b, "TLS_KEY_PATH=%s\n\n", c.TLSKeyPath)

	fmt.Fprintf(&b, "# VLESS + REALITY (TCP fallback — resists UDP QoS throttling)\n")
	fmt.Fprintf(&b, "REALITY_PORT=%d\n", c.RealityPort)
	fmt.Fprintf(&b, "REALITY_UUID=%s\n", c.RealityUUID)
	fmt.Fprintf(&b, "REALITY_PRIVATE_KEY=%s\n", c.RealityPrivateKey)
	fmt.Fprintf(&b, "REALITY_PUBLIC_KEY=%s\n", c.RealityPublicKey)
	fmt.Fprintf(&b, "REALITY_SHORT_ID=%s\n", c.RealityShortID)
	fmt.Fprintf(&b, "REALITY_SERVER_NAME=%s\n", c.RealityServerName)
	fmt.Fprintf(&b, "REALITY_HANDSHAKE_SERVER=%s\n", c.RealityHandshakeServer)
	fmt.Fprintf(&b, "REALITY_HANDSHAKE_PORT=%d\n", c.RealityHandshakePort)
	return b.String()
}
