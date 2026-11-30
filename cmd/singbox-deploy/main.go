package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/9Ashwin/singbox-deploy/internal/config"
	"github.com/9Ashwin/singbox-deploy/internal/crypto"
	"github.com/9Ashwin/singbox-deploy/internal/render"
)

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "init":
		return runInit(args[1:], stdout, stderr)
	case "render":
		return runRender(args[1:], stdout, stderr)
	case "verify":
		return runVerify(args[1:], stdout, stderr)
	case "version":
		fmt.Fprintf(stdout, "singbox-deploy %s\n", version)
		return 0
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "singbox-deploy — Dual-protocol sing-box (Hysteria2 + VLESS-REALITY) & Clash Verge deployer")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  singbox-deploy init    --domain <host> [--env .env] [--obfs] [--force]")
	fmt.Fprintln(w, "  singbox-deploy render  [--env .env] [--out generated]")
	fmt.Fprintln(w, "  singbox-deploy verify  [--env .env] [--out generated] [--skip-docker]")
	fmt.Fprintln(w, "  singbox-deploy version")
}

func runInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)

	domain := fs.String("domain", "", "TLS domain pointing to the server (required)")
	envPath := fs.String("env", ".env", "output path for .env file")
	nodePrefix := fs.String("prefix", config.DefaultNodePrefix, "node name prefix in Clash profile")
	iface := fs.String("iface", config.DefaultNetInterface, "primary network interface for UDP port hopping")
	hy2Port := fs.Int("hy2-port", config.DefaultHy2Port, "Hysteria2 UDP listen port")
	hopStart := fs.Int("hop-start", config.DefaultHy2HopStart, "UDP port hopping start (0 to disable)")
	hopEnd := fs.Int("hop-end", config.DefaultHy2HopEnd, "UDP port hopping end (0 to disable)")
	realityPort := fs.Int("reality-port", config.DefaultRealityPort, "VLESS-REALITY TCP listen port")
	realitySNI := fs.String("reality-sni", config.DefaultRealitySNI, "VLESS-REALITY masquerade server_name")
	enableObfs := fs.Bool("obfs", false, "generate Salamander obfuscation password for Hysteria2")
	force := fs.Bool("force", false, "overwrite existing .env file")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *domain == "" {
		fmt.Fprintln(stderr, "error: --domain is required")
		return 2
	}

	if !*force {
		if _, err := os.Stat(*envPath); err == nil {
			fmt.Fprintf(stderr, "error: %s already exists (use --force to overwrite)\n", *envPath)
			return 1
		} else if !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(stderr, "error: check %s: %v\n", *envPath, err)
			return 1
		}
	}

	cfg, err := config.NewDefault(*domain)
	if err != nil {
		fmt.Fprintf(stderr, "error: generate secrets: %v\n", err)
		return 1
	}
	cfg.NodePrefix = *nodePrefix
	cfg.NetInterface = *iface
	cfg.Hy2Port = *hy2Port
	cfg.Hy2HopStart = *hopStart
	cfg.Hy2HopEnd = *hopEnd
	cfg.RealityPort = *realityPort
	cfg.RealityServerName = *realitySNI
	cfg.RealityHandshakeServer = *realitySNI
	if *enableObfs {
		obfsPass, err := crypto.GeneratePassword(24)
		if err != nil {
			fmt.Fprintf(stderr, "error: generate obfs password: %v\n", err)
			return 1
		}
		cfg.Hy2ObfsPassword = obfsPass
	}

	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(stderr, "error: invalid configuration:\n%v\n", err)
		return 1
	}

	if err := os.WriteFile(*envPath, []byte(cfg.FormatEnv()), 0o600); err != nil {
		fmt.Fprintf(stderr, "error: write %s: %v\n", *envPath, err)
		return 1
	}
	if err := os.Chmod(*envPath, 0o600); err != nil {
		fmt.Fprintf(stderr, "error: chmod %s: %v\n", *envPath, err)
		return 1
	}

	fmt.Fprintf(stdout, "Initialized %s (mode 0600)\n", *envPath)
	fmt.Fprintf(stdout, "Next: review %s, then run `singbox-deploy render`\n", *envPath)
	return 0
}

func runRender(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	fs.SetOutput(stderr)

	envPath := fs.String("env", ".env", "path to .env file")
	outDir := fs.String("out", "generated", "output directory for rendered artifacts")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := loadAndValidateEnv(*envPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	if err := render.WriteAll(cfg, *outDir); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "Rendered artifacts into %s/\n", *outDir)
	fmt.Fprintln(stdout, "  - sing-box.json       (server config)")
	fmt.Fprintln(stdout, "  - clash-profile.yaml  (Clash Verge / Mihomo client profile)")
	fmt.Fprintln(stdout, "  - docker-compose.yml  (host-network container stack)")
	fmt.Fprintln(stdout, "  - sysctl-tuning.conf  (BBR + 16MB UDP/TCP buffers)")
	fmt.Fprintln(stdout, "  - port-hopping.sh     (nftables/iptables UDP port hopping)")
	return 0
}

func runVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)

	envPath := fs.String("env", ".env", "path to .env file")
	outDir := fs.String("out", "generated", "directory containing rendered artifacts")
	skipDocker := fs.Bool("skip-docker", false, "skip external sing-box/docker config check")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := loadAndValidateEnv(*envPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	required := []string{
		"sing-box.json",
		"clash-profile.yaml",
		"docker-compose.yml",
		"sysctl-tuning.conf",
		"port-hopping.sh",
	}
	for _, name := range required {
		p := filepath.Join(*outDir, name)
		info, err := os.Stat(p)
		if err != nil || info.Size() == 0 {
			fmt.Fprintf(stderr, "error: missing or empty artifact %s\n", p)
			return 1
		}
	}

	sbPath := filepath.Join(*outDir, "sing-box.json")
	raw, err := os.ReadFile(sbPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: read %s: %v\n", sbPath, err)
		return 1
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		fmt.Fprintf(stderr, "error: invalid JSON in %s: %v\n", sbPath, err)
		return 1
	}

	if !*skipDocker {
		absSB, err := filepath.Abs(sbPath)
		if err != nil {
			fmt.Fprintf(stderr, "error: resolve %s: %v\n", sbPath, err)
			return 1
		}
		if _, err := exec.LookPath("sing-box"); err == nil {
			cmd := exec.Command("sing-box", "check", "-c", absSB)
			cmd.Stdout = stdout
			cmd.Stderr = stderr
			if err := cmd.Run(); err != nil {
				fmt.Fprintf(stderr, "error: sing-box check failed: %v\n", err)
				return 1
			}
			fmt.Fprintln(stdout, "sing-box check (native): OK")
		} else if _, err := exec.LookPath("docker"); err == nil {
			dockerArgs := buildDockerVerifyArgs(absSB, cfg.TLSCertDir, cfg.SingBoxImage)
			cmd := exec.Command("docker", dockerArgs...)
			cmd.Stdout = stdout
			cmd.Stderr = stderr
			if err := cmd.Run(); err != nil {
				fmt.Fprintf(stderr, "error: docker sing-box check failed: %v\n", err)
				return 1
			}
			fmt.Fprintln(stdout, "sing-box check (docker): OK")
		} else {
			fmt.Fprintln(stdout, "note: neither sing-box nor docker found; skipped binary schema check")
		}
	}

	fmt.Fprintln(stdout, "Verification passed.")
	return 0
}

func buildDockerVerifyArgs(absSingBoxPath, certDir, image string) []string {
	args := []string{
		"run", "--rm",
		"-v", absSingBoxPath + ":/etc/sing-box/config.json:ro",
	}
	if certDir != "" {
		if info, err := os.Stat(certDir); err == nil && info.IsDir() {
			args = append(args, "-v", certDir+":"+certDir+":ro")
		}
	}
	args = append(args, image, "check", "-c", "/etc/sing-box/config.json")
	return args
}

func loadAndValidateEnv(path string) (config.Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return config.Config{}, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	cfg, err := config.ParseEnv(f)
	if err != nil {
		return config.Config{}, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return config.Config{}, fmt.Errorf("validate %s:\n%w", path, err)
	}
	return cfg, nil
}
