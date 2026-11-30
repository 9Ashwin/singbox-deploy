package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIInitRenderVerifyLifecycle(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	outDir := filepath.Join(dir, "generated")

	var stdout, stderr bytes.Buffer
	code := run([]string{"init", "--domain", "proxy.example.com", "--env", envPath, "--obfs"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("init failed (code=%d): stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	// Ensure existing .env is protected without --force.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"init", "--domain", "proxy.example.com", "--env", envPath}, &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected non-zero exit when .env exists without --force")
	}
	if !strings.Contains(stderr.String(), "already exists") {
		t.Fatalf("expected 'already exists' error, got %q", stderr.String())
	}

	// Render generated artifacts.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"render", "--env", envPath, "--out", outDir}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("render failed (code=%d): stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	// Verify generated artifacts offline (skipping external docker check).
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"verify", "--env", envPath, "--out", outDir, "--skip-docker"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("verify failed (code=%d): stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	// Confirm .env has strict 0600 permissions.
	info, err := os.Stat(envPath)
	if err != nil {
		t.Fatalf("stat .env: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected .env mode 0600, got %o", info.Mode().Perm())
	}
}

func TestCLIRejectsMissingDomainOnInit(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"init", "--env", filepath.Join(t.TempDir(), ".env")}, &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected non-zero exit when --domain is omitted")
	}
}

func TestBuildDockerVerifyArgsMountsExistingCertDir(t *testing.T) {
	certDir := t.TempDir()
	args := buildDockerVerifyArgs("/tmp/sing-box.json", certDir, "ghcr.io/sagernet/sing-box:v1.14.6")
	joined := strings.Join(args, " ")
	wantMount := "-v " + certDir + ":" + certDir + ":ro"
	if !strings.Contains(joined, wantMount) {
		t.Fatalf("expected certDir mount %q in %q", wantMount, joined)
	}

	missingArgs := buildDockerVerifyArgs("/tmp/sing-box.json", filepath.Join(certDir, "does-not-exist"), "ghcr.io/sagernet/sing-box:v1.14.6")
	if strings.Contains(strings.Join(missingArgs, " "), "does-not-exist") {
		t.Fatalf("expected missing certDir to be omitted, got %v", missingArgs)
	}
}
