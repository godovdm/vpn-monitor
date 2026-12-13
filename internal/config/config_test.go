package config_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/godovdm/vpn-monitor/internal/config"
)

func TestLoadFallsBackToDefaultsWhenNoFileExists(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	cfg, err := config.LoadFrom(
		"",
		func(string) string { return "" },
		func() (string, error) { return home, nil },
	)
	if err != nil {
		t.Fatalf(
			"LoadFrom() unexpected error: %v",
			err,
		)
	}

	if cfg.Daemon.Host != "127.0.0.1" {
		t.Errorf(
			"Daemon.Host = %q, want 127.0.0.1",
			cfg.Daemon.Host,
		)
	}
	if cfg.Daemon.Port <= 0 {
		t.Errorf(
			"Daemon.Port = %d, want > 0",
			cfg.Daemon.Port,
		)
	}
	if cfg.Router.ClashURL != "http://192.168.2.1:9090" {
		t.Errorf(
			"Router.ClashURL = %q, want http://192.168.2.1:9090",
			cfg.Router.ClashURL,
		)
	}
	if cfg.Router.PollInterval != 30*time.Second {
		t.Errorf(
			"Router.PollInterval = %v, want 30s",
			cfg.Router.PollInterval,
		)
	}
	if cfg.Router.SlowThreshold != 500*time.Millisecond {
		t.Errorf(
			"Router.SlowThreshold = %v, want 500ms",
			cfg.Router.SlowThreshold,
		)
	}
	if cfg.CanaryPollInterval != 60*time.Second {
		t.Errorf(
			"CanaryPollInterval = %v, want 60s",
			cfg.CanaryPollInterval,
		)
	}
	if cfg.Egress.CacheTTL != 30*time.Minute {
		t.Errorf(
			"Egress.CacheTTL = %v, want 30m",
			cfg.Egress.CacheTTL,
		)
	}
}

func TestLoadFromDefaultHomePath(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	cfgDir := filepath.Join(
		home,
		".config",
		"vpn-monitor",
	)
	if err := os.MkdirAll(
		cfgDir,
		0o755,
	); err != nil {
		t.Fatalf(
			"MkdirAll() error: %v",
			err,
		)
	}

	content := `
daemon:
  port: 19999
router:
  clash_url: "http://10.0.0.1:9090"
  secret: "yaml-secret"
  slow_threshold: 750ms
  endpoints:
    MAIN-out: "185.10.10.10:443"
canaries:
  - name: "Google"
    url: "https://google.com"
    expected_via: "router"
dns:
  stub_ips:
    - "10.255.255.1"
`
	cfgPath := filepath.Join(
		cfgDir,
		"config.yaml",
	)
	if err := os.WriteFile(
		cfgPath,
		[]byte(content),
		0o600,
	); err != nil {
		t.Fatalf(
			"WriteFile() error: %v",
			err,
		)
	}

	cfg, err := config.LoadFrom(
		"",
		func(string) string { return "" },
		func() (string, error) { return home, nil },
	)
	if err != nil {
		t.Fatalf(
			"LoadFrom() unexpected error: %v",
			err,
		)
	}

	if cfg.Daemon.Port != 19999 {
		t.Errorf(
			"Daemon.Port = %d, want 19999",
			cfg.Daemon.Port,
		)
	}
	// Omitted field retains default.
	if cfg.Daemon.Host != "127.0.0.1" {
		t.Errorf(
			"Daemon.Host = %q, want 127.0.0.1",
			cfg.Daemon.Host,
		)
	}
	if cfg.Router.ClashURL != "http://10.0.0.1:9090" {
		t.Errorf(
			"Router.ClashURL = %q, want http://10.0.0.1:9090",
			cfg.Router.ClashURL,
		)
	}
	if cfg.Router.Secret != "yaml-secret" {
		t.Errorf(
			"Router.Secret = %q, want yaml-secret",
			cfg.Router.Secret,
		)
	}
	if cfg.Router.SlowThreshold != 750*time.Millisecond {
		t.Errorf(
			"Router.SlowThreshold = %v, want 750ms",
			cfg.Router.SlowThreshold,
		)
	}
	if cfg.Router.Endpoints["MAIN-out"] != "185.10.10.10:443" {
		t.Errorf(
			"Router.Endpoints[MAIN-out] = %q, want 185.10.10.10:443",
			cfg.Router.Endpoints["MAIN-out"],
		)
	}
	if len(cfg.Canaries) != 1 || cfg.Canaries[0].ExpectedVia != "router" {
		t.Errorf(
			"Canaries = %+v, want 1 canary with expected_via=router",
			cfg.Canaries,
		)
	}
	if len(cfg.DNS.StubIPs) != 1 || cfg.DNS.StubIPs[0] != "10.255.255.1" {
		t.Errorf(
			"DNS.StubIPs = %v, want [10.255.255.1]",
			cfg.DNS.StubIPs,
		)
	}
}

func TestLoadPrecedenceAndClashSecretEnvOverride(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	envPath := filepath.Join(
		dir,
		"env.yaml",
	)
	explicitPath := filepath.Join(
		dir,
		"explicit.yaml",
	)

	if err := os.WriteFile(
		envPath,
		[]byte("daemon:\n  port: 11111\nrouter:\n  secret: from-env-file\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		explicitPath,
		[]byte("daemon:\n  port: 22222\nrouter:\n  secret: from-explicit-file\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}

	env := map[string]string{
		"VPN_MONITOR_CONFIG": envPath,
		"CLASH_SECRET":       "env-override-secret",
	}
	getenv := func(k string) string { return env[k] }
	homeDir := func() (string, error) { return dir, nil }

	// Explicit path wins over VPN_MONITOR_CONFIG; CLASH_SECRET wins over YAML.
	cfg, err := config.LoadFrom(
		explicitPath,
		getenv,
		homeDir,
	)
	if err != nil {
		t.Fatalf(
			"LoadFrom(explicit) error: %v",
			err,
		)
	}
	if cfg.Daemon.Port != 22222 {
		t.Errorf(
			"Daemon.Port = %d, want 22222",
			cfg.Daemon.Port,
		)
	}
	if cfg.Router.Secret != "env-override-secret" {
		t.Errorf(
			"Router.Secret = %q, want env-override-secret",
			cfg.Router.Secret,
		)
	}

	// Empty explicit path uses VPN_MONITOR_CONFIG.
	cfgEnv, err := config.LoadFrom(
		"",
		getenv,
		homeDir,
	)
	if err != nil {
		t.Fatalf(
			"LoadFrom(env) error: %v",
			err,
		)
	}
	if cfgEnv.Daemon.Port != 11111 {
		t.Errorf(
			"Daemon.Port = %d, want 11111",
			cfgEnv.Daemon.Port,
		)
	}
}

func TestLoadReturnsErrorForMissingExplicitFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	missing := filepath.Join(
		dir,
		"does-not-exist.yaml",
	)
	_, err := config.LoadFrom(
		missing,
		func(string) string { return "" },
		func() (string, error) { return dir, nil },
	)
	if err == nil {
		t.Fatal("expected error for missing explicit config file, got nil")
	}
}
