package render_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/9Ashwin/singbox-deploy/internal/config"
	"github.com/9Ashwin/singbox-deploy/internal/render"
)

func sampleConfig(t *testing.T) config.Config {
	t.Helper()
	cfg, err := config.NewDefault("proxy.example.com")
	if err != nil {
		t.Fatalf("NewDefault: %v", err)
	}
	return cfg
}

func TestRenderSingBoxDualProtocolSchema(t *testing.T) {
	cfg := sampleConfig(t)
	cfg.Hy2ObfsPassword = "obfs-secret-value-1234"

	raw, err := render.RenderSingBox(cfg)
	if err != nil {
		t.Fatalf("RenderSingBox failed: %v", err)
	}

	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, raw)
	}

	inbounds, ok := doc["inbounds"].([]any)
	if !ok || len(inbounds) != 2 {
		t.Fatalf("expected 2 inbounds, got %#v", doc["inbounds"])
	}

	hy2 := inbounds[0].(map[string]any)
	if hy2["type"] != "hysteria2" {
		t.Fatalf("expected first inbound hysteria2, got %v", hy2["type"])
	}
	// Server up_mbps must map to client download Mbps, and down_mbps to client upload Mbps.
	if int(hy2["up_mbps"].(float64)) != cfg.Hy2ClientDownMbps {
		t.Fatalf("server up_mbps mismatch: got %v want %d", hy2["up_mbps"], cfg.Hy2ClientDownMbps)
	}
	if int(hy2["down_mbps"].(float64)) != cfg.Hy2ClientUpMbps {
		t.Fatalf("server down_mbps mismatch: got %v want %d", hy2["down_mbps"], cfg.Hy2ClientUpMbps)
	}
	obfs := hy2["obfs"].(map[string]any)
	if obfs["type"] != "salamander" || obfs["password"] != cfg.Hy2ObfsPassword {
		t.Fatalf("unexpected obfs block: %#v", obfs)
	}

	vless := inbounds[1].(map[string]any)
	if vless["type"] != "vless" || int(vless["listen_port"].(float64)) != cfg.RealityPort {
		t.Fatalf("unexpected vless inbound: %#v", vless)
	}

	// Verify sing-box 1.13+ compliance: no legacy block/dns outbound.
	outbounds := doc["outbounds"].([]any)
	if len(outbounds) != 1 || outbounds[0].(map[string]any)["type"] != "direct" {
		t.Fatalf("expected single direct outbound (no legacy block outbound), got %#v", outbounds)
	}

	// Verify SSRF protection via route reject rule.
	if !strings.Contains(string(raw), `"ip_is_private": true`) || !strings.Contains(string(raw), `"action": "reject"`) {
		t.Fatalf("expected ip_is_private reject rule in route:\n%s", raw)
	}
}

func TestRenderSingBoxOmitsObfsWhenEmpty(t *testing.T) {
	cfg := sampleConfig(t)
	cfg.Hy2ObfsPassword = ""

	raw, err := render.RenderSingBox(cfg)
	if err != nil {
		t.Fatalf("RenderSingBox failed: %v", err)
	}
	if strings.Contains(string(raw), "salamander") {
		t.Fatalf("expected salamander obfs to be omitted when password is empty")
	}
}

func TestRenderClashProfileIncludesBothNodesAndFallback(t *testing.T) {
	cfg := sampleConfig(t)
	cfg.Hy2ObfsPassword = "obfs-secret-value-1234"

	out, err := render.RenderClashProfile(cfg)
	if err != nil {
		t.Fatalf("RenderClashProfile failed: %v", err)
	}
	text := string(out)

	checks := []string{
		"name: SG-Hy2",
		"type: hysteria2",
		`ports: "20000-40000"`,
		"hop-interval: 30",
		"obfs: salamander",
		`up: "50 Mbps"`,
		`down: "200 Mbps"`,
		"name: SG-Reality",
		"type: vless",
		"flow: xtls-rprx-vision",
		"public-key: " + cfg.RealityPublicKey,
		"short-id: " + cfg.RealityShortID,
		"name: Auto-Fallback",
		"type: fallback",
		"name: Auto-Fastest",
		"type: url-test",
	}
	for _, want := range checks {
		if !strings.Contains(text, want) {
			t.Errorf("clash profile missing %q\n--- profile ---\n%s", want, text)
		}
	}
}

func TestRenderClashProfileOmitsPortsWhenHopDisabled(t *testing.T) {
	cfg := sampleConfig(t)
	cfg.Hy2HopStart = 0
	cfg.Hy2HopEnd = 0

	out, err := render.RenderClashProfile(cfg)
	if err != nil {
		t.Fatalf("RenderClashProfile failed: %v", err)
	}
	if strings.Contains(string(out), "hop-interval:") {
		t.Fatalf("expected hop-interval omitted when port hopping is disabled")
	}
}

func TestWriteAllCreatesExpectedFilesAndPermissions(t *testing.T) {
	cfg := sampleConfig(t)
	dir := t.TempDir()

	if err := render.WriteAll(cfg, dir); err != nil {
		t.Fatalf("WriteAll failed: %v", err)
	}

	expected := map[string]os.FileMode{
		"sing-box.json":      0o600,
		"clash-profile.yaml": 0o600,
		"docker-compose.yml": 0o644,
		"sysctl-tuning.conf": 0o644,
		"port-hopping.sh":    0o755,
	}
	for name, wantMode := range expected {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("missing rendered file %s: %v", name, err)
		}
		if info.Size() == 0 {
			t.Fatalf("rendered file %s is empty", name)
		}
		if got := info.Mode().Perm(); got != wantMode {
			t.Errorf("file %s mode = %o, want %o", name, got, wantMode)
		}
	}
}
